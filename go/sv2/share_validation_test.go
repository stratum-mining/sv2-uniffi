package sv2_test

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// Shares are mined against targets easy enough for a handful of nonces to do: what a
// channel accepts, remembers and counts, and which jobs it keeps.

// easyNbits is the regtest proof of work limit, which half of all hashes meet.
const easyNbits uint32 = 0x207fffff

// easyTarget is met by half of all hashes.
func easyTarget() []byte {
	target := repeatedByte(0xff, 32)
	target[31] = 0x7f
	return target
}

func otherPrevHashBytes() []byte {
	reversed := prevHashBytes()
	for i, j := 0, len(reversed)-1; i < j; i, j = i+1, j-1 {
		reversed[i], reversed[j] = reversed[j], reversed[i]
	}
	return reversed
}

func setNewPrevHashOn(prevHash []byte, nbits uint32) sv2.SetNewPrevHashTemplateDistribution {
	message := makeSetNewPrevHash(channelsNtime)
	message.PrevHash = prevHash
	message.Nbits = nbits
	return message
}

// putOnTip gives the channel the same template every time, so the same header on the
// same prev_hash, and returns the id of the job it activates.
func putOnTip(t *testing.T, channel *sv2.Sv2ExtendedChannelServer, prevHash []byte, nbits uint32) uint32 {
	t.Helper()
	if err := channel.OnNewTemplate(makeTemplate(true), []sv2.TxOutput{makeTxOutput()}); err != nil {
		t.Fatalf("OnNewTemplate failed: %v", err)
	}
	if err := channel.OnSetNewPrevHash(setNewPrevHashOn(prevHash, nbits)); err != nil {
		t.Fatalf("OnSetNewPrevHash failed: %v", err)
	}
	job, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed: %v", err)
	}
	defer job.Destroy()
	id, _ := job.GetJobId()
	return id
}

// submitShare returns the result of an accepted share, or the reason of a refused one.
func submitShare(t *testing.T, channel *sv2.Sv2ExtendedChannelServer, jobID, nonce uint32) (sv2.ShareValidationResult, *sv2.ShareValidationError) {
	t.Helper()
	result, err := channel.ValidateShare(sv2.SubmitSharesExtended{
		ChannelId:      1,
		SequenceNumber: nonce,
		JobId:          jobID,
		Nonce:          nonce,
		Ntime:          channelsNtime,
		Version:        channelsVersion,
		Extranonce:     repeatedByte(0x00, 20),
	})
	if err == nil {
		return result, nil
	}
	var failed *sv2.Sv2ServerExtendedChannelErrorShareValidationFailed
	if !errors.As(err, &failed) {
		t.Fatalf("ValidateShare failed without a reason: %v", err)
	}
	return nil, &failed.Error_
}

func refusedAs(reason *sv2.ShareValidationError, want sv2.ShareValidationError) bool {
	return reason != nil && *reason == want
}

func TestShareValidation(t *testing.T) {
	extendedAllocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 22, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(extended) failed: %v", err)
	}
	defer extendedAllocator.Destroy()
	standardAllocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 32, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(standard) failed: %v", err)
	}
	defer standardAllocator.Destroy()

	extended := func(tag string, maxPastJobs *uint32) (*sv2.Sv2ExtendedChannelServer, error) {
		prefix, err := extendedAllocator.AllocateExtended(20)
		if err != nil {
			t.Fatalf("AllocateExtended failed: %v", err)
		}
		defer prefix.Destroy()
		return sv2.NewSv2ExtendedChannelServer(1, "test", prefix, easyTarget(), 1.0, true, 20, 2, 1.0, tag, maxPastJobs)
	}
	mustExtended := func(maxPastJobs *uint32) *sv2.Sv2ExtendedChannelServer {
		channel, err := extended("test", maxPastJobs)
		if err != nil {
			t.Fatalf("NewSv2ExtendedChannelServer failed: %v", err)
		}
		return channel
	}
	standard := func(tag string) (*sv2.Sv2StandardChannelServer, error) {
		prefix, err := standardAllocator.AllocateStandard()
		if err != nil {
			t.Fatalf("AllocateStandard failed: %v", err)
		}
		defer prefix.Destroy()
		return sv2.NewSv2StandardChannelServer(2, "test", prefix, easyTarget(), 1.0, 2, 1.0, tag, nil)
	}
	group := func(tag string) (*sv2.Sv2GroupChannelServer, error) {
		return sv2.NewSv2GroupChannelServer(10, 22, true, tag)
	}

	// A tag that does not fit the coinbase scriptSig is refused when the channel is opened.
	longTag := strings.Repeat("x", 80)
	if _, err := extended(longTag, nil); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected ScriptSigSizeTooLarge for an extended channel, got %v", err)
	}
	if _, err := standard(longTag); !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected ScriptSigSizeTooLarge for a standard channel, got %v", err)
	}
	if _, err := group(longTag); !errors.Is(err, sv2.ErrSv2ServerGroupChannelErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected ScriptSigSizeTooLarge for a group channel, got %v", err)
	}
	// The tag and the full extranonce have 84 bytes between them.
	sized := mustExtended(nil)
	fullSize, _ := sized.GetFullExtranonceSize()
	sized.Destroy()
	fitting, err := extended(strings.Repeat("x", 84-int(fullSize)), nil)
	if err != nil {
		t.Fatalf("an extended channel with a tag that fits the budget was refused: %v", err)
	}
	fitting.Destroy()
	if _, err := extended(strings.Repeat("x", 85-int(fullSize)), nil); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected ScriptSigSizeTooLarge for a tag one byte past the budget, got %v", err)
	}

	// The setters make the same check: a tag of 60 characters leaves no room for a longer
	// extranonce.
	tight, err := extended(strings.Repeat("x", 60), nil)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer(60 character tag) failed: %v", err)
	}
	defer tight.Destroy()
	tightPrefix, _ := tight.GetExtranoncePrefix()
	if err := tight.SetUpstreamExtranoncePrefix(repeatedByte(0x01, 4)); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected ScriptSigSizeTooLarge for an upstream prefix, got %v", err)
	}
	longerAllocator, err := sv2.NewSv2ExtranonceAllocator(repeatedByte(0xff, 9), 30, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(longer) failed: %v", err)
	}
	defer longerAllocator.Destroy()
	longerPrefix, err := longerAllocator.AllocateExtended(20)
	if err != nil {
		t.Fatalf("AllocateExtended(longer) failed: %v", err)
	}
	defer longerPrefix.Destroy()
	if err := tight.SetExtranoncePrefix(longerPrefix); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected ScriptSigSizeTooLarge for an extranonce prefix, got %v", err)
	}
	if got, _ := tight.GetExtranoncePrefix(); !bytes.Equal(got, tightPrefix) {
		t.Fatalf("a refused prefix changed the channel: %x", got)
	}
	// A prefix that passes 32 bytes with the channel's rollable size is refused.
	roomy := mustExtended(nil)
	defer roomy.Destroy()
	wideAllocator, err := sv2.NewSv2ExtranonceAllocator(repeatedByte(0xff, 20), 32, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(wide) failed: %v", err)
	}
	defer wideAllocator.Destroy()
	widePrefix, err := wideAllocator.AllocateExtended(11)
	if err != nil {
		t.Fatalf("AllocateExtended(wide) failed: %v", err)
	}
	defer widePrefix.Destroy()
	wideLen, _ := widePrefix.Len()
	if rollable, _ := roomy.GetRollableExtranonceSize(); uint32(wideLen)+uint32(rollable) <= 32 {
		t.Fatalf("the prefix (%d) and the rollable size (%d) do not pass 32 bytes", wideLen, rollable)
	}
	if err := roomy.SetExtranoncePrefix(widePrefix); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorExtranoncePrefixTooLarge) {
		t.Fatalf("expected ExtranoncePrefixTooLarge for a prefix that passes 32 bytes with the rollable size, got %v", err)
	}
	// A standard channel with room for it takes the upstream's bytes in front of its prefix.
	shortAllocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 8, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(short) failed: %v", err)
	}
	defer shortAllocator.Destroy()
	shortAllocated, err := shortAllocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard(short) failed: %v", err)
	}
	defer shortAllocated.Destroy()
	shortStandard, err := sv2.NewSv2StandardChannelServer(2, "test", shortAllocated, easyTarget(), 1.0, 2, 1.0, "test", nil)
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer(short) failed: %v", err)
	}
	defer shortStandard.Destroy()
	shortPrefix, _ := shortStandard.GetExtranoncePrefix()
	if err := shortStandard.SetUpstreamExtranoncePrefix([]byte{0x01, 0x02}); err != nil {
		t.Fatalf("standard SetUpstreamExtranoncePrefix failed: %v", err)
	}
	if got, _ := shortStandard.GetExtranoncePrefix(); !bytes.Equal(got, append([]byte{0x01, 0x02}, shortPrefix...)) {
		t.Fatalf("the upstream prefix was not put in front of the standard channel's: %x", got)
	}

	sizedGroup, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer sizedGroup.Destroy()
	if err := sizedGroup.SetFullExtranonceSize(80); err != nil {
		t.Fatalf("SetFullExtranonceSize(80) failed: %v", err)
	}
	if err := sizedGroup.SetFullExtranonceSize(91); !errors.Is(err, sv2.ErrSv2ServerGroupChannelErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected ScriptSigSizeTooLarge for a full extranonce size of 91, got %v", err)
	}
	if got, err := sizedGroup.GetFullExtranonceSize(); err != nil || got != 80 {
		t.Fatalf("GetFullExtranonceSize() = (%d, %v), want (80, nil)", got, err)
	}

	// A standard channel imports the job an extended channel of the same full extranonce
	// size holds, with that job's id and coinbase outputs.
	sharedAllocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 22, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(shared) failed: %v", err)
	}
	defer sharedAllocator.Destroy()
	rollable, _ := sharedAllocator.RollableExtranonceSize()
	importingStandard := func() *sv2.Sv2StandardChannelServer {
		prefix, err := sharedAllocator.AllocateStandard()
		if err != nil {
			t.Fatalf("AllocateStandard(shared) failed: %v", err)
		}
		defer prefix.Destroy()
		channel, err := sv2.NewSv2StandardChannelServer(2, "test", prefix, easyTarget(), 1.0, 2, 1.0, "other", nil)
		if err != nil {
			t.Fatalf("NewSv2StandardChannelServer(importing) failed: %v", err)
		}
		return channel
	}
	sourcePrefix, err := sharedAllocator.AllocateExtended(rollable)
	if err != nil {
		t.Fatalf("AllocateExtended(shared) failed: %v", err)
	}
	defer sourcePrefix.Destroy()
	source, err := sv2.NewSv2ExtendedChannelServer(1, "test", sourcePrefix, easyTarget(), 1.0, true, uint16(rollable), 2, 1.0, "test", nil)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer(source) failed: %v", err)
	}
	defer source.Destroy()
	putOnTip(t, source, prevHashBytes(), channelsNbits)
	sourceJob, err := some(source.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob(source) failed: %v", err)
	}
	defer sourceJob.Destroy()
	sourceJobID, _ := sourceJob.GetJobId()
	sourceOutputs, _ := sourceJob.GetCoinbaseOutputs()

	importer := importingStandard()
	defer importer.Destroy()
	if err := importer.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("importer OnSetNewPrevHash failed: %v", err)
	}
	if err := importer.OnGroupChannelJob(sourceJob); err != nil {
		t.Fatalf("standard OnGroupChannelJob failed: %v", err)
	}
	imported, err := some(importer.GetActiveJob())
	if err != nil {
		t.Fatalf("importer GetActiveJob failed: %v", err)
	}
	defer imported.Destroy()
	if id, _ := imported.GetJobId(); id != sourceJobID {
		t.Fatalf("imported job id = %d, want %d", id, sourceJobID)
	}
	importedOutputs, _ := imported.GetCoinbaseOutputs()
	if len(importedOutputs) == 0 || len(importedOutputs) != len(sourceOutputs) {
		t.Fatalf("imported job has %d coinbase outputs, want %d", len(importedOutputs), len(sourceOutputs))
	}
	for i := range importedOutputs {
		if importedOutputs[i].Value != sourceOutputs[i].Value || !bytes.Equal(importedOutputs[i].ScriptPubkey, sourceOutputs[i].ScriptPubkey) {
			t.Fatalf("imported coinbase output %d differs from the job it was built from", i)
		}
	}

	// A job below the importing channel's chain tip is refused.
	ahead := importingStandard()
	defer ahead.Destroy()
	laterTip := setNewPrevHashOn(prevHashBytes(), channelsNbits)
	laterTip.NtimeStart = channelsNtime + 10
	if err := ahead.OnSetNewPrevHash(laterTip); err != nil {
		t.Fatalf("ahead OnSetNewPrevHash failed: %v", err)
	}
	if err := ahead.OnGroupChannelJob(sourceJob); !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorJobNtimeStartBelowChainTip) {
		t.Fatalf("expected JobNtimeStartBelowChainTip, got %v", err)
	}

	// The job a group channel builds goes to its member channels as it is: an extended and
	// a standard channel of the group's full extranonce size take it under the group's id.
	fanOutGroup, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer fanOutGroup.Destroy()
	groupOutputs := []sv2.TxOutput{makeTxOutput()}
	if err := fanOutGroup.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("group OnNewTemplate failed: %v", err)
	}
	if err := fanOutGroup.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("group OnSetNewPrevHash failed: %v", err)
	}
	groupJob, err := some(fanOutGroup.GetActiveJob())
	if err != nil {
		t.Fatalf("group GetActiveJob failed: %v", err)
	}
	defer groupJob.Destroy()
	groupJobID, _ := groupJob.GetJobId()
	if future, err := groupJob.IsFuture(); err != nil || future {
		t.Fatalf("the group's active job IsFuture() = (%v, %v), want (false, nil)", future, err)
	}
	memberExtended := mustExtended(nil)
	defer memberExtended.Destroy()
	if err := memberExtended.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("member OnSetNewPrevHash failed: %v", err)
	}
	if err := memberExtended.OnGroupChannelJob(groupJob); err != nil {
		t.Fatalf("extended OnGroupChannelJob(group job) failed: %v", err)
	}
	if job, err := some(memberExtended.GetActiveJob()); err != nil {
		t.Fatalf("member GetActiveJob failed: %v", err)
	} else {
		id, _ := job.GetJobId()
		job.Destroy()
		if id != groupJobID {
			t.Fatalf("extended member's active job id = %d, want %d", id, groupJobID)
		}
	}
	memberStandard := importingStandard()
	defer memberStandard.Destroy()
	if err := memberStandard.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("standard member OnSetNewPrevHash failed: %v", err)
	}
	if err := memberStandard.OnGroupChannelJob(groupJob); err != nil {
		t.Fatalf("standard OnGroupChannelJob(group job) failed: %v", err)
	}
	if job, err := some(memberStandard.GetActiveJob()); err != nil {
		t.Fatalf("standard member GetActiveJob failed: %v", err)
	} else {
		id, _ := job.GetJobId()
		job.Destroy()
		if id != groupJobID {
			t.Fatalf("standard member's active job id = %d, want %d", id, groupJobID)
		}
	}
	if err := fanOutGroup.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("group OnNewTemplate failed: %v", err)
	}
	futureGroupJobID, _ := fanOutGroup.GetFutureJobIdFromTemplateId(1)
	if futureGroupJobID == nil {
		t.Fatal("the group has no future job for its template")
	}
	if job, err := fanOutGroup.GetFutureJob(*futureGroupJobID); err != nil || job == nil {
		t.Fatalf("group GetFutureJob = (%v, %v), want a job", job, err)
	} else {
		future, _ := (*job).IsFuture()
		(*job).Destroy()
		if !future {
			t.Fatal("the group's future job is not a future job")
		}
	}
	if job, err := fanOutGroup.GetFutureJob(12345); err != nil || job != nil {
		t.Fatalf("group GetFutureJob(unknown) = (%v, %v), want (nil, nil)", job, err)
	}

	// A future template with the template_id of a kept future job replaces that job.
	replaced := mustExtended(nil)
	defer replaced.Destroy()
	if err := replaced.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate failed: %v", err)
	}
	firstJobID, _ := replaced.GetFutureJobIdFromTemplateId(1)
	if err := replaced.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate failed: %v", err)
	}
	secondJobID, _ := replaced.GetFutureJobIdFromTemplateId(1)
	if firstJobID == nil || secondJobID == nil || *firstJobID == *secondJobID {
		t.Fatalf("future job ids of a reused template_id = (%v, %v), want two ids", firstJobID, secondJobID)
	}
	if job, err := replaced.GetFutureJob(*firstJobID); err != nil || job != nil {
		t.Fatalf("the future job of a reused template_id was kept: (%v, %v)", job, err)
	}
	if job, err := replaced.GetFutureJob(*secondJobID); err != nil || job == nil {
		t.Fatalf("the future job that replaced another is not kept: (%v, %v)", job, err)
	} else {
		(*job).Destroy()
	}

	// A future job under the job id of a kept future job replaces it, and the template of
	// the replaced job no longer leads to a job.
	groupWithFutureJob := func(templateID uint64) (*sv2.Sv2GroupChannelServer, uint32) {
		sourceGroup, err := group("test")
		if err != nil {
			t.Fatalf("group channel: %v", err)
		}
		template := makeTemplate(true)
		template.TemplateId = templateID
		if err := sourceGroup.OnNewTemplate(template, groupOutputs); err != nil {
			t.Fatalf("group OnNewTemplate failed: %v", err)
		}
		jobID, _ := sourceGroup.GetFutureJobIdFromTemplateId(templateID)
		if jobID == nil {
			t.Fatal("the group has no future job for its template")
		}
		return sourceGroup, *jobID
	}
	earlierGroup, earlierJobID := groupWithFutureJob(1)
	defer earlierGroup.Destroy()
	laterGroup, laterJobID := groupWithFutureJob(2)
	defer laterGroup.Destroy()
	earlierJob, err := earlierGroup.GetFutureJob(earlierJobID)
	if err != nil || earlierJob == nil {
		t.Fatalf("group GetFutureJob = (%v, %v), want a job", earlierJob, err)
	}
	laterJob, err := laterGroup.GetFutureJob(laterJobID)
	if err != nil || laterJob == nil {
		t.Fatalf("group GetFutureJob = (%v, %v), want a job", laterJob, err)
	}
	earlier, later := *earlierJob, *laterJob
	defer earlier.Destroy()
	defer later.Destroy()
	sharedJobID, _ := earlier.GetJobId()
	if id, _ := later.GetJobId(); id != sharedJobID {
		t.Fatalf("the first future jobs of two groups have job ids %d and %d, want one id", sharedJobID, id)
	}
	renamed := mustExtended(nil)
	defer renamed.Destroy()
	if err := renamed.OnGroupChannelJob(earlier); err != nil {
		t.Fatalf("OnGroupChannelJob with a future job failed: %v", err)
	}
	if id, _ := renamed.GetFutureJobIdFromTemplateId(1); id == nil || *id != sharedJobID {
		t.Fatalf("an imported future job is not found by its template_id: %v", id)
	}
	if err := renamed.OnGroupChannelJob(later); err != nil {
		t.Fatalf("OnGroupChannelJob under the id of a future job failed: %v", err)
	}
	if id, _ := renamed.GetFutureJobIdFromTemplateId(1); id != nil {
		t.Fatalf("the template of a future job replaced under its job id still leads to job %d", *id)
	}
	if id, _ := renamed.GetFutureJobIdFromTemplateId(2); id == nil || *id != sharedJobID {
		t.Fatalf("the future job that took a job id is not found by its template_id: %v", id)
	}

	// A job imported under the id of a stale job replaces it: shares that name the id are
	// validated against the imported job.
	reusing := mustExtended(nil)
	defer reusing.Destroy()
	if err := reusing.SetTarget(easyTarget()); err != nil {
		t.Fatalf("SetTarget failed: %v", err)
	}
	staleJobID := putOnTip(t, reusing, prevHashBytes(), channelsNbits)
	putOnTip(t, reusing, otherPrevHashBytes(), channelsNbits)
	if _, reason := submitShare(t, reusing, staleJobID, 0); !refusedAs(reason, sv2.ShareValidationErrorStale) {
		t.Fatalf("the job of the tip the channel left is not stale: %v", reason)
	}
	sameIDGroup, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer sameIDGroup.Destroy()
	if err := sameIDGroup.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("group OnNewTemplate failed: %v", err)
	}
	if err := sameIDGroup.OnSetNewPrevHash(setNewPrevHashOn(otherPrevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("group OnSetNewPrevHash failed: %v", err)
	}
	sameIDJob, err := some(sameIDGroup.GetActiveJob())
	if err != nil {
		t.Fatalf("group GetActiveJob failed: %v", err)
	}
	defer sameIDJob.Destroy()
	if id, _ := sameIDJob.GetJobId(); id != staleJobID {
		t.Fatalf("the group's first job id = %d, want the channel's first job id %d", id, staleJobID)
	}
	if err := reusing.OnGroupChannelJob(sameIDJob); err != nil {
		t.Fatalf("OnGroupChannelJob under a stale id failed: %v", err)
	}
	anyAccepted := false
	for n := uint32(1); n < 60; n++ {
		_, reason := submitShare(t, reusing, staleJobID, n)
		if refusedAs(reason, sv2.ShareValidationErrorStale) {
			t.Fatal("a share on a job imported under a stale id is stale")
		}
		anyAccepted = anyAccepted || reason == nil
	}
	if !anyAccepted {
		t.Fatal("no share on a job imported under a stale id was accepted")
	}

	// The job declaration client constructors add the miner's tag after the pool's.
	poolTag := "pool"
	jdcPrefix, err := extendedAllocator.AllocateExtended(20)
	if err != nil {
		t.Fatalf("AllocateExtended failed: %v", err)
	}
	defer jdcPrefix.Destroy()
	jdcExtended, err := sv2.Sv2ExtendedChannelServerNewForJobDeclarationClient(1, "test", jdcPrefix, easyTarget(), 1.0, true, 20, 2, 1.0, &poolTag, "miner", nil)
	if err != nil {
		t.Fatalf("Sv2ExtendedChannelServerNewForJobDeclarationClient failed: %v", err)
	}
	defer jdcExtended.Destroy()
	jdcStandardPrefix, err := standardAllocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer jdcStandardPrefix.Destroy()
	jdcStandard, err := sv2.Sv2StandardChannelServerNewForJobDeclarationClient(2, "test", jdcStandardPrefix, easyTarget(), 1.0, 2, 1.0, nil, "miner", nil)
	if err != nil {
		t.Fatalf("Sv2StandardChannelServerNewForJobDeclarationClient failed: %v", err)
	}
	defer jdcStandard.Destroy()
	jdcGroup, err := sv2.Sv2GroupChannelServerNewForJobDeclarationClient(10, 22, true, &poolTag, "miner")
	if err != nil {
		t.Fatalf("Sv2GroupChannelServerNewForJobDeclarationClient failed: %v", err)
	}
	defer jdcGroup.Destroy()
	told := func() *sv2.Sv2ExtendedJob {
		putOnTip(t, jdcExtended, prevHashBytes(), channelsNbits)
		job, err := some(jdcExtended.GetActiveJob())
		if err != nil {
			t.Fatalf("GetActiveJob(jdc) failed: %v", err)
		}
		return job
	}()
	defer told.Destroy()
	toldMessage, _ := told.GetJobMessage()
	if !bytes.Contains(toldMessage.CoinbaseTxPrefix, []byte("Sv2/pool/miner/")) {
		t.Fatalf("the extended coinbase does not carry the tags as Sv2/pool/miner/: %x", toldMessage.CoinbaseTxPrefix)
	}
	if err := jdcGroup.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("jdc group OnNewTemplate failed: %v", err)
	}
	if err := jdcGroup.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("jdc group OnSetNewPrevHash failed: %v", err)
	}
	if job, err := some(jdcGroup.GetActiveJob()); err != nil {
		t.Fatalf("jdc group GetActiveJob failed: %v", err)
	} else {
		message, _ := job.GetJobMessage()
		job.Destroy()
		if !bytes.Contains(message.CoinbaseTxPrefix, []byte("Sv2/pool/miner/")) {
			t.Fatalf("the group coinbase does not carry the tags as Sv2/pool/miner/: %x", message.CoinbaseTxPrefix)
		}
	}
	if err := jdcStandard.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("jdc standard OnNewTemplate failed: %v", err)
	}
	if err := jdcStandard.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("jdc standard OnSetNewPrevHash failed: %v", err)
	}
	jdcStandardJob, err := some(jdcStandard.GetActiveJob())
	if err != nil {
		t.Fatalf("jdc standard GetActiveJob failed: %v", err)
	}
	defer jdcStandardJob.Destroy()
	if prefix, _ := jdcStandardJob.GetCoinbaseTxPrefix(); !bytes.Contains(prefix, []byte("Sv2//miner/")) {
		t.Fatalf("the standard coinbase does not carry the miner's tag as Sv2//miner/: %x", prefix)
	}

	// What a job tells about itself.
	if version, err := told.GetVersion(); err != nil || version != channelsVersion {
		t.Fatalf("GetVersion() = (%d, %v), want (%d, nil)", version, err, channelsVersion)
	}
	if allowed, err := told.VersionRollingAllowed(); err != nil || !allowed {
		t.Fatalf("VersionRollingAllowed() = (%v, %v), want (true, nil)", allowed, err)
	}
	if path, err := told.GetMerklePath(); err != nil || len(path) != 0 {
		t.Fatalf("GetMerklePath() = (%v, %v), want an empty path", path, err)
	}
	if prefix, _ := told.GetCoinbaseTxPrefixWithoutBip141(); !bytes.Equal(prefix, toldMessage.CoinbaseTxPrefix) {
		t.Fatal("the coinbase prefix without BIP141 data is not the one of the job message")
	}
	if suffix, _ := told.GetCoinbaseTxSuffixWithoutBip141(); !bytes.Equal(suffix, toldMessage.CoinbaseTxSuffix) {
		t.Fatal("the coinbase suffix without BIP141 data is not the one of the job message")
	}
	if prefix, _ := told.GetCoinbaseTxPrefixWithBip141(); !bytes.Equal(prefix[4:6], []byte{0x00, 0x01}) {
		t.Fatalf("the coinbase prefix with BIP141 data has no marker and flag: %x", prefix[:8])
	}
	if suffix, _ := told.GetCoinbaseTxSuffixWithBip141(); len(suffix) <= len(toldMessage.CoinbaseTxSuffix) {
		t.Fatal("the coinbase suffix with BIP141 data has no witness")
	}
	standardRoot, _ := jdcStandardJob.GetMerkleRoot()
	if message, _ := jdcStandardJob.GetJobMessage(); !bytes.Equal(standardRoot, message.MerkleRoot) {
		t.Fatal("the standard job's merkle root is not the one of its message")
	}
	if got := sv2.Sv2SeenSharesBudget(1.0); got != 4096 {
		t.Fatalf("Sv2SeenSharesBudget(1.0) = %d, want 4096", got)
	}
	// The channel constructors take the rate as a 32-bit float and widen it: the budget of a
	// channel is the one at that value, not the one at the 64-bit value it was rounded from.
	if got := sv2.Sv2SeenSharesBudget(3.415); got != 4098 {
		t.Fatalf("Sv2SeenSharesBudget(3.415) = %d, want 4098", got)
	}
	rate := float32(3.415)
	if got := sv2.Sv2SeenSharesBudget(float64(rate)); got != 4097 {
		t.Fatalf("Sv2SeenSharesBudget of a channel at 3.415 = %d, want 4097", got)
	}

	// An accepted share, the batch it starts, and its duplicates.
	channel := mustExtended(nil)
	defer channel.Destroy()
	if err := channel.SetTarget(easyTarget()); err != nil {
		t.Fatalf("SetTarget failed: %v", err)
	}
	jobID := putOnTip(t, channel, prevHashBytes(), channelsNbits)
	nonce := uint32(0)
	for ; nonce < 1000; nonce++ {
		if _, reason := submitShare(t, channel, jobID, nonce); reason == nil {
			break
		}
	}
	if nonce == 1000 {
		t.Fatal("no share was accepted out of 1000 nonces")
	}
	if _, reason := submitShare(t, channel, jobID, nonce); !refusedAs(reason, sv2.ShareValidationErrorDuplicateShare) {
		t.Fatalf("an accepted share was not refused as a duplicate: %v", reason)
	}
	accounting, _ := channel.GetShareAccounting()
	if accounting.GetSharesAccepted() != 1 || accounting.ShouldAcknowledge() {
		t.Fatal("one accepted share does not fill a batch of two")
	}
	if got := accounting.GetRejectedSharesErrorCount("duplicate-share"); got != 1 {
		t.Fatalf("GetRejectedSharesErrorCount(duplicate-share) = %d, want 1", got)
	}
	accounting.Destroy()
	if needed, err := channel.ClosePartialShareBatch(); err != nil || !needed {
		t.Fatalf("ClosePartialShareBatch() = (%v, %v), want (true, nil)", needed, err)
	}
	accounting, _ = channel.GetShareAccounting()
	if got := accounting.GetLastBatchAccepted(); got != 1 {
		t.Fatalf("GetLastBatchAccepted() = %d, want 1", got)
	}
	// The work of a batch is whole, as SubmitShares.Success carries it: a share worth less
	// than 1 adds to the channel's sum and leaves the batch at 0.
	if work, batchWork := accounting.GetShareWorkSum(), accounting.GetLastBatchWorkSum(); !(0.0 < work && work < 1.0) || batchWork != 0 {
		t.Fatalf("the work of a batch is not the truncated work of its shares: sum %v, batch %d", work, batchWork)
	}
	accounting.Destroy()
	if needed, err := channel.ClosePartialShareBatch(); err != nil || needed {
		t.Fatalf("ClosePartialShareBatch() on a closed batch = (%v, %v), want (false, nil)", needed, err)
	}

	// The share is still a duplicate when the channel returns to the prev_hash it was
	// accepted on, on a job that gives it the same header.
	putOnTip(t, channel, otherPrevHashBytes(), channelsNbits)
	if _, reason := submitShare(t, channel, jobID, nonce); !refusedAs(reason, sv2.ShareValidationErrorStale) {
		t.Fatalf("a share on the job of a tip the channel left is not stale: %v", reason)
	}
	sameHeaderJobID := putOnTip(t, channel, prevHashBytes(), channelsNbits)
	if _, reason := submitShare(t, channel, sameHeaderJobID, nonce); !refusedAs(reason, sv2.ShareValidationErrorDuplicateShare) {
		t.Fatalf("a share accepted on a prev_hash was accepted again on returning to it: %v", reason)
	}

	// The channel refuses shares once it remembers as many as its budget allows.
	budgetChannel := mustExtended(nil)
	defer budgetChannel.Destroy()
	if err := budgetChannel.SetTarget(easyTarget()); err != nil {
		t.Fatalf("SetTarget failed: %v", err)
	}
	budgetJobID := putOnTip(t, budgetChannel, prevHashBytes(), channelsNbits)
	exhausted := false
	for n := uint32(0); n < 30_000 && !exhausted; n++ {
		_, reason := submitShare(t, budgetChannel, budgetJobID, n)
		exhausted = refusedAs(reason, sv2.ShareValidationErrorSeenSharesBudgetExhausted)
	}
	accounting, _ = budgetChannel.GetShareAccounting()
	if !exhausted || !accounting.IsSeenSharesBudgetExhausted() {
		t.Fatal("the seen shares budget was not exhausted")
	}
	if got := accounting.GetSharesAccepted(); got != 4096 {
		t.Fatalf("GetSharesAccepted() before the budget = %d, want 4096", got)
	}
	accounting.Destroy()

	// A share that meets the network target is a block, also when it misses the job
	// target, which no hash meets here.
	blockChannel := mustExtended(nil)
	defer blockChannel.Destroy()
	hardestTarget := repeatedByte(0x00, 32)
	hardestTarget[0] = 0x01
	if err := blockChannel.SetTarget(hardestTarget); err != nil {
		t.Fatalf("SetTarget(hardest) failed: %v", err)
	}
	blockJobID := putOnTip(t, blockChannel, prevHashBytes(), easyNbits)
	blocks := uint32(0)
	for n := uint32(0); n < 200; n++ {
		result, reason := submitShare(t, blockChannel, blockJobID, n)
		if reason != nil {
			continue
		}
		block, ok := result.(sv2.ShareValidationResultBlockFound)
		if !ok {
			t.Fatalf("a share that is not a block was accepted: %T", result)
		}
		if block.TemplateId == nil || *block.TemplateId != 1 || len(block.Coinbase) == 0 || len(block.ShareHash) != 32 {
			t.Fatalf("a found block does not carry its template, coinbase and hash: %+v", block)
		}
		// The template's outputs hold a witness commitment, so the coinbase has a witness:
		// the marker and flag bytes follow its version.
		if !bytes.Equal(block.Coinbase[4:6], []byte{0x00, 0x01}) {
			t.Fatalf("the coinbase of a template with a witness commitment has no witness: %x", block.Coinbase[:8])
		}
		blocks++
	}
	if blocks < 50 {
		t.Fatalf("%d blocks out of 200 nonces, want about half", blocks)
	}
	accounting, _ = blockChannel.GetShareAccounting()
	if accounting.GetBlocksFound() != blocks || accounting.GetSharesAccepted() != blocks {
		t.Fatalf("blocks found = %d, shares accepted = %d, want %d of each", accounting.GetBlocksFound(), accounting.GetSharesAccepted(), blocks)
	}
	// None of these blocks meets the job target, so each is credited the network
	// difficulty, which is 2^-31 for 0x207fffff.
	if work := accounting.GetShareWorkSum(); math.Abs(work*math.Pow(2, 31)-float64(blocks)) > 0.5 {
		t.Fatalf("blocks were not credited the network difficulty: %v for %d blocks", work, blocks)
	}
	if accounting.GetBestDiff() <= 0 {
		t.Fatal("a block was not counted in best_diff")
	}
	accounting.Destroy()

	// A block closes the batch it lands in, full or not: its SubmitShares.Success is sent
	// then, and there is nothing left to close.
	loneBlockChannel := mustExtended(nil)
	defer loneBlockChannel.Destroy()
	if err := loneBlockChannel.SetTarget(hardestTarget); err != nil {
		t.Fatalf("SetTarget(hardest) failed: %v", err)
	}
	loneBlockJobID := putOnTip(t, loneBlockChannel, prevHashBytes(), easyNbits)
	loneBlock := false
	for n := uint32(0); n < 200 && !loneBlock; n++ {
		result, _ := submitShare(t, loneBlockChannel, loneBlockJobID, n)
		_, loneBlock = result.(sv2.ShareValidationResultBlockFound)
	}
	if !loneBlock {
		t.Fatal("no block out of 200 nonces")
	}
	accounting, _ = loneBlockChannel.GetShareAccounting()
	if accounting.GetLastBatchAccepted() != 1 || accounting.ShouldAcknowledge() {
		t.Fatal("one block does not make a batch of one share that is not full")
	}
	accounting.Destroy()
	if needed, err := loneBlockChannel.ClosePartialShareBatch(); err != nil || needed {
		t.Fatalf("the batch a block closed was closed again: (%v, %v)", needed, err)
	}

	// Without a witness commitment in the template's outputs the coinbase has no witness.
	bareChannel := mustExtended(nil)
	defer bareChannel.Destroy()
	if err := bareChannel.SetTarget(hardestTarget); err != nil {
		t.Fatalf("SetTarget(hardest) failed: %v", err)
	}
	bareTemplate := makeTemplate(true)
	bareTemplate.CoinbaseTxOutputsCount = 0
	bareTemplate.CoinbaseTxOutputs = []byte{}
	if err := bareChannel.OnNewTemplate(bareTemplate, []sv2.TxOutput{makeTxOutput()}); err != nil {
		t.Fatalf("OnNewTemplate(no commitment) failed: %v", err)
	}
	if err := bareChannel.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), easyNbits)); err != nil {
		t.Fatalf("OnSetNewPrevHash failed: %v", err)
	}
	bareJob, err := some(bareChannel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed: %v", err)
	}
	bareJobID, _ := bareJob.GetJobId()
	bareJob.Destroy()
	var bareCoinbase []byte
	for n := uint32(0); n < 200 && bareCoinbase == nil; n++ {
		result, _ := submitShare(t, bareChannel, bareJobID, n)
		if block, ok := result.(sv2.ShareValidationResultBlockFound); ok {
			bareCoinbase = block.Coinbase
		}
	}
	if bareCoinbase == nil || bareCoinbase[4] != 0x01 {
		t.Fatalf("the coinbase of a template without a witness commitment has a witness: %x", bareCoinbase)
	}

	// A template that is not a future one needs the chain tip, and one whose coinbase
	// prefix does not fit the coinbase scriptSig is refused.
	longPrefixTemplate := makeTemplate(true)
	longPrefixTemplate.CoinbasePrefix = repeatedByte(0x00, 70)
	templateOutputs := []sv2.TxOutput{makeTxOutput()}
	tiplessExtended := mustExtended(nil)
	defer tiplessExtended.Destroy()
	if err := tiplessExtended.OnNewTemplate(makeTemplate(false), templateOutputs); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorChainTipNotSet) {
		t.Fatalf("expected ChainTipNotSet on an extended channel, got %v", err)
	}
	if err := tiplessExtended.OnNewTemplate(longPrefixTemplate, templateOutputs); !wrapsError[sv2.Sv2ServerExtendedChannelErrorJobFactoryError](err, sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected JobFactoryError(ScriptSigSizeTooLarge) on an extended channel, got %v", err)
	}
	tiplessStandard, err := standard("test")
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer tiplessStandard.Destroy()
	if err := tiplessStandard.OnNewTemplate(makeTemplate(false), templateOutputs); !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorChainTipNotSet) {
		t.Fatalf("expected ChainTipNotSet on a standard channel, got %v", err)
	}
	if err := tiplessStandard.OnNewTemplate(longPrefixTemplate, templateOutputs); !wrapsError[sv2.Sv2ServerStandardChannelErrorJobFactoryError](err, sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected JobFactoryError(ScriptSigSizeTooLarge) on a standard channel, got %v", err)
	}
	tiplessGroup, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer tiplessGroup.Destroy()
	if err := tiplessGroup.OnNewTemplate(makeTemplate(false), templateOutputs); !errors.Is(err, sv2.ErrSv2ServerGroupChannelErrorChainTipNotSet) {
		t.Fatalf("expected ChainTipNotSet on a group channel, got %v", err)
	}
	if err := tiplessGroup.OnNewTemplate(longPrefixTemplate, templateOutputs); !wrapsError[sv2.Sv2ServerGroupChannelErrorJobFactoryError](err, sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected JobFactoryError(ScriptSigSizeTooLarge) on a group channel, got %v", err)
	}

	// Past jobs are kept up to max_past_jobs.
	one := uint32(1)
	capped := mustExtended(&one)
	defer capped.Destroy()
	jobIDs := []uint32{putOnTip(t, capped, prevHashBytes(), channelsNbits)}
	for i := 0; i < 2; i++ {
		if err := capped.OnNewTemplate(makeTemplate(false), []sv2.TxOutput{makeTxOutput()}); err != nil {
			t.Fatalf("OnNewTemplate(future=false) failed: %v", err)
		}
		job, err := some(capped.GetActiveJob())
		if err != nil {
			t.Fatalf("GetActiveJob failed: %v", err)
		}
		id, _ := job.GetJobId()
		job.Destroy()
		jobIDs = append(jobIDs, id)
	}
	for i, want := range []bool{false, true, false} {
		past, err := capped.GetPastJob(jobIDs[i])
		if err != nil || (past != nil) != want {
			t.Fatalf("GetPastJob(job %d) kept = %v (%v), want %v", i, past != nil, err, want)
		}
		if past != nil {
			(*past).Destroy()
		}
	}
	// A share on the job that was dropped is a share on a job the channel does not know.
	if _, reason := submitShare(t, capped, jobIDs[0], 0); !refusedAs(reason, sv2.ShareValidationErrorInvalidJobId) {
		t.Fatalf("a share on an evicted job was not refused as an unknown job: %v", reason)
	}
	accounting, _ = capped.GetShareAccounting()
	if got := accounting.GetRejectedSharesErrorCount("invalid-job-id"); got != 1 {
		t.Fatalf("GetRejectedSharesErrorCount(invalid-job-id) = %d, want 1", got)
	}
	accounting.Destroy()

	// Future jobs are kept up to 16.
	futures := mustExtended(nil)
	defer futures.Destroy()
	for templateID := uint64(1); templateID <= 17; templateID++ {
		template := makeTemplate(true)
		template.TemplateId = templateID
		if err := futures.OnNewTemplate(template, []sv2.TxOutput{makeTxOutput()}); err != nil {
			t.Fatalf("OnNewTemplate(%d) failed: %v", templateID, err)
		}
	}
	for templateID, want := range map[uint64]bool{1: false, 2: true, 17: true} {
		id, err := futures.GetFutureJobIdFromTemplateId(templateID)
		if err != nil || (id != nil) != want {
			t.Fatalf("future job of template %d kept = %v (%v), want %v", templateID, id != nil, err, want)
		}
	}

	// The pool tag goes into the coinbase scriptSig as Sv2/<tag>//.
	tagged := mustExtended(nil)
	defer tagged.Destroy()
	putOnTip(t, tagged, prevHashBytes(), channelsNbits)
	taggedJob, err := some(tagged.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob(tagged) failed: %v", err)
	}
	taggedMessage, err := taggedJob.GetJobMessage()
	taggedJob.Destroy()
	if err != nil || !bytes.Contains(taggedMessage.CoinbaseTxPrefix, []byte("Sv2/test//")) {
		t.Fatalf("the coinbase does not carry the pool tag as Sv2/test//: %x (%v)", taggedMessage.CoinbaseTxPrefix, err)
	}

	// A SetNewPrevHash that names a template none of the kept future jobs is of fails, and
	// leaves the chain tip as it was.
	unknownTemplate := setNewPrevHashOn(prevHashBytes(), channelsNbits)
	unknownTemplate.TemplateId = 99
	futureOutputs := []sv2.TxOutput{makeTxOutput()}
	unknownExtended := mustExtended(nil)
	defer unknownExtended.Destroy()
	if err := unknownExtended.OnNewTemplate(makeTemplate(true), futureOutputs); err != nil {
		t.Fatalf("OnNewTemplate failed: %v", err)
	}
	if err := unknownExtended.OnSetNewPrevHash(unknownTemplate); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorTemplateIdNotFound) {
		t.Fatalf("expected TemplateIdNotFound on an extended channel, got %v", err)
	}
	if tip, err := unknownExtended.GetChainTip(); err != nil || tip != nil {
		t.Fatalf("a refused SetNewPrevHash set the extended chain tip: (%v, %v)", tip, err)
	}
	unknownStandard, err := standard("test")
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer unknownStandard.Destroy()
	if err := unknownStandard.OnNewTemplate(makeTemplate(true), futureOutputs); err != nil {
		t.Fatalf("standard OnNewTemplate failed: %v", err)
	}
	if err := unknownStandard.OnSetNewPrevHash(unknownTemplate); !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorTemplateIdNotFound) {
		t.Fatalf("expected TemplateIdNotFound on a standard channel, got %v", err)
	}
	if tip, err := unknownStandard.GetChainTip(); err != nil || tip != nil {
		t.Fatalf("a refused SetNewPrevHash set the standard chain tip: (%v, %v)", tip, err)
	}
	unknownGroup, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer unknownGroup.Destroy()
	if err := unknownGroup.OnNewTemplate(makeTemplate(true), futureOutputs); err != nil {
		t.Fatalf("group OnNewTemplate failed: %v", err)
	}
	if err := unknownGroup.OnSetNewPrevHash(unknownTemplate); !errors.Is(err, sv2.ErrSv2ServerGroupChannelErrorTemplateIdNotFound) {
		t.Fatalf("expected TemplateIdNotFound on a group channel, got %v", err)
	}
	if tip, err := unknownGroup.GetChainTip(); err != nil || tip != nil {
		t.Fatalf("a refused SetNewPrevHash set the group chain tip: (%v, %v)", tip, err)
	}

	// A channel of another full extranonce size is not added to a group.
	if err := unknownGroup.AddChannelId(5, 23); !errors.Is(err, sv2.ErrSv2ServerGroupChannelErrorFullExtranonceSizeMismatch) {
		t.Fatalf("expected FullExtranonceSizeMismatch for another full extranonce size, got %v", err)
	}
	if has, err := unknownGroup.HasChannelId(5); err != nil || has {
		t.Fatalf("HasChannelId(5) after a refused AddChannelId = (%v, %v), want (false, nil)", has, err)
	}
	if empty, err := unknownGroup.IsEmpty(); err != nil || !empty {
		t.Fatalf("IsEmpty() after a refused AddChannelId = (%v, %v), want (true, nil)", empty, err)
	}

	// A SetNewPrevHash with no future job kept is applied, and the active job goes.
	tiplessExtendedChannel := mustExtended(nil)
	defer tiplessExtendedChannel.Destroy()
	if err := tiplessExtendedChannel.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("extended OnSetNewPrevHash without a future job failed: %v", err)
	}
	if tip, err := tiplessExtendedChannel.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, prevHashBytes()) {
		t.Fatalf("extended GetChainTip() = (%v, %v), want the chain tip the message set", tip, err)
	}
	if err := tiplessExtendedChannel.OnNewTemplate(makeTemplate(false), []sv2.TxOutput{makeTxOutput()}); err != nil {
		t.Fatalf("extended OnNewTemplate failed: %v", err)
	}
	if job, err := some(tiplessExtendedChannel.GetActiveJob()); err != nil {
		t.Fatalf("extended GetActiveJob failed: %v", err)
	} else {
		job.Destroy()
	}
	if err := tiplessExtendedChannel.OnSetNewPrevHash(setNewPrevHashOn(otherPrevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("extended OnSetNewPrevHash without a future job failed: %v", err)
	}
	if tip, err := tiplessExtendedChannel.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, otherPrevHashBytes()) {
		t.Fatalf("extended GetChainTip() = (%v, %v), want the new chain tip", tip, err)
	}
	if job, err := tiplessExtendedChannel.GetActiveJob(); err != nil || job != nil {
		t.Fatalf("expected no active extended job after the tip moved, got (%v, %v)", job, err)
	}
	groupChannel, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer groupChannel.Destroy()
	if err := groupChannel.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("group OnSetNewPrevHash without a future job failed: %v", err)
	}
	if tip, err := groupChannel.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, prevHashBytes()) {
		t.Fatalf("group GetChainTip() = (%v, %v), want the chain tip the message set", tip, err)
	}
	if err := groupChannel.OnNewTemplate(makeTemplate(false), []sv2.TxOutput{makeTxOutput()}); err != nil {
		t.Fatalf("group OnNewTemplate failed: %v", err)
	}
	if job, err := some(groupChannel.GetActiveJob()); err != nil {
		t.Fatalf("group GetActiveJob failed: %v", err)
	} else {
		job.Destroy()
	}
	if err := groupChannel.OnSetNewPrevHash(setNewPrevHashOn(otherPrevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("group OnSetNewPrevHash without a future job failed: %v", err)
	}
	if tip, err := groupChannel.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, otherPrevHashBytes()) {
		t.Fatalf("group GetChainTip() = (%v, %v), want the new chain tip", tip, err)
	}
	if job, err := groupChannel.GetActiveJob(); err != nil || job != nil {
		t.Fatalf("expected no active group job after the tip moved, got (%v, %v)", job, err)
	}

	standardChannel, err := standard("test")
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer standardChannel.Destroy()
	if err := standardChannel.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("standard OnSetNewPrevHash without a future job failed: %v", err)
	}
	if tip, err := standardChannel.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, prevHashBytes()) {
		t.Fatalf("standard GetChainTip() = (%v, %v), want the chain tip the message set", tip, err)
	}
	if err := standardChannel.OnNewTemplate(makeTemplate(false), []sv2.TxOutput{makeTxOutput()}); err != nil {
		t.Fatalf("standard OnNewTemplate failed: %v", err)
	}
	if job, err := some(standardChannel.GetActiveJob()); err != nil {
		t.Fatalf("standard GetActiveJob failed: %v", err)
	} else {
		job.Destroy()
	}
	if err := standardChannel.OnSetNewPrevHash(setNewPrevHashOn(otherPrevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("standard OnSetNewPrevHash without a future job failed: %v", err)
	}
	if tip, err := standardChannel.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, otherPrevHashBytes()) {
		t.Fatalf("standard GetChainTip() = (%v, %v), want the new chain tip", tip, err)
	}
	if job, err := standardChannel.GetActiveJob(); err != nil || job != nil {
		t.Fatalf("expected no active standard job after the tip moved, got (%v, %v)", job, err)
	}

	// A custom job whose coinbase prefix does not fit the coinbase scriptSig is refused.
	custom := mustExtended(nil)
	defer custom.Destroy()
	customJob := makeSetCustomMiningJob(channelsNtime)
	customJob.CoinbasePrefix = repeatedByte(0x00, 2)
	if _, err := custom.OnSetCustomMiningJob(customJob); err != nil {
		t.Fatalf("OnSetCustomMiningJob with a 2 byte coinbase prefix failed: %v", err)
	}
	customJob.CoinbasePrefix = repeatedByte(0x00, 90)
	if _, err := custom.OnSetCustomMiningJob(customJob); !wrapsError[sv2.Sv2ServerExtendedChannelErrorJobFactoryError](err, sv2.ErrSv2JobFactoryErrorScriptSigSizeTooLarge) {
		t.Fatalf("expected JobFactoryError(ScriptSigSizeTooLarge) for a 90 byte coinbase prefix, got %v", err)
	}

	// A custom job goes stale when the chain tip moves, and a share on it is told so.
	moved := mustExtended(nil)
	defer moved.Destroy()
	movedJob := makeSetCustomMiningJob(channelsNtime)
	movedJob.CoinbasePrefix = repeatedByte(0x00, 2)
	movedJobID, err := moved.OnSetCustomMiningJob(movedJob)
	if err != nil {
		t.Fatalf("OnSetCustomMiningJob failed: %v", err)
	}
	if err := moved.OnSetNewPrevHash(setNewPrevHashOn(otherPrevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("OnSetNewPrevHash after a custom job failed: %v", err)
	}
	if _, reason := submitShare(t, moved, movedJobID, 0); !refusedAs(reason, sv2.ShareValidationErrorStale) {
		t.Fatalf("a share on a custom job of the tip the channel left is not stale: %v", reason)
	}
	if job, err := moved.GetActiveJob(); err != nil || job != nil {
		t.Fatalf("expected no active extended job after the tip moved, got (%v, %v)", job, err)
	}

	// A job imported under the id of a past job replaces it.
	pastNamesake := mustExtended(nil)
	defer pastNamesake.Destroy()
	firstID := putOnTip(t, pastNamesake, prevHashBytes(), channelsNbits)
	if err := pastNamesake.OnNewTemplate(makeTemplate(false), groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate(future=false) failed: %v", err)
	}
	secondJob, err := some(pastNamesake.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed: %v", err)
	}
	secondID, _ := secondJob.GetJobId()
	secondJob.Destroy()
	if past, err := pastNamesake.GetPastJob(firstID); err != nil || past == nil {
		t.Fatalf("the job a template replaced is not a past job: (%v, %v)", past, err)
	} else {
		(*past).Destroy()
	}
	namesakeGroup, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer namesakeGroup.Destroy()
	if err := namesakeGroup.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("group OnNewTemplate failed: %v", err)
	}
	if err := namesakeGroup.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("group OnSetNewPrevHash failed: %v", err)
	}
	namesake, err := some(namesakeGroup.GetActiveJob())
	if err != nil {
		t.Fatalf("group GetActiveJob failed: %v", err)
	}
	defer namesake.Destroy()
	if id, _ := namesake.GetJobId(); id != firstID {
		t.Fatalf("the group's first job id = %d, want the channel's first job id %d", id, firstID)
	}
	if err := pastNamesake.OnGroupChannelJob(namesake); err != nil {
		t.Fatalf("OnGroupChannelJob under a past id failed: %v", err)
	}
	if job, err := some(pastNamesake.GetActiveJob()); err != nil {
		t.Fatalf("GetActiveJob after the import failed: %v", err)
	} else {
		id, _ := job.GetJobId()
		job.Destroy()
		if id != firstID {
			t.Fatalf("active job id after the import = %d, want %d", id, firstID)
		}
	}
	if past, err := pastNamesake.GetPastJob(firstID); err != nil || past != nil {
		t.Fatalf("the past job the imported job shares its id with was kept: (%v, %v)", past, err)
	}
	if past, err := pastNamesake.GetPastJob(secondID); err != nil || past == nil {
		t.Fatalf("the job the imported job replaced is not a past job: (%v, %v)", past, err)
	} else {
		(*past).Destroy()
	}

	// The tag pushed into the scriptSig, `Sv2/<pool tag>/<miner tag>/`, is at most 75 bytes:
	// a longer one passes the constructor and is refused when a job is built.
	taggedGroup := func(tagLen int) *sv2.Sv2GroupChannelServer {
		tagged, err := sv2.NewSv2GroupChannelServer(10, 10, true, strings.Repeat("x", tagLen))
		if err != nil {
			t.Fatalf("NewSv2GroupChannelServer(tag of %d characters) failed: %v", tagLen, err)
		}
		return tagged
	}
	shortPrefixTemplate := makeTemplate(true)
	shortPrefixTemplate.CoinbasePrefix = repeatedByte(0x00, 4)
	shortTagged := taggedGroup(69)
	defer shortTagged.Destroy()
	if err := shortTagged.OnNewTemplate(shortPrefixTemplate, groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate on a group with a tag of 69 characters failed: %v", err)
	}
	longTagged := taggedGroup(70)
	defer longTagged.Destroy()
	if err := longTagged.OnNewTemplate(shortPrefixTemplate, groupOutputs); !wrapsError[sv2.Sv2ServerGroupChannelErrorJobFactoryError](err, sv2.ErrSv2JobFactoryErrorCoinbaseTxPrefixError) {
		t.Fatalf("expected JobFactoryError(CoinbaseTxPrefixError) on a group whose tag is longer than a push of 75 bytes, got %v", err)
	}

	acceptsOneOf200 := func(on *sv2.Sv2ExtendedChannelServer, job uint32) bool {
		for n := uint32(0); n < 200; n++ {
			if _, reason := submitShare(t, on, job, n); reason == nil {
				return true
			}
		}
		return false
	}

	// A SetNewPrevHash that is refused leaves the active job as it was: its target is kept
	// and its shares are accepted.
	kept := mustExtended(nil)
	defer kept.Destroy()
	if err := kept.SetTarget(easyTarget()); err != nil {
		t.Fatalf("SetTarget failed: %v", err)
	}
	keptJobID := putOnTip(t, kept, prevHashBytes(), channelsNbits)
	laterTemplate := makeTemplate(true)
	laterTemplate.TemplateId = 5
	if err := kept.OnNewTemplate(laterTemplate, groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate(later) failed: %v", err)
	}
	unknownOnOtherTip := setNewPrevHashOn(otherPrevHashBytes(), channelsNbits)
	unknownOnOtherTip.TemplateId = 99
	if err := kept.OnSetNewPrevHash(unknownOnOtherTip); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorTemplateIdNotFound) {
		t.Fatalf("expected TemplateIdNotFound with an active job, got %v", err)
	}
	if tip, err := kept.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, prevHashBytes()) {
		t.Fatalf("a refused SetNewPrevHash changed the chain tip: (%v, %v)", tip, err)
	}
	if target, err := kept.GetJobTarget(keptJobID); err != nil || target == nil {
		t.Fatalf("a refused SetNewPrevHash dropped a job target: (%v, %v)", target, err)
	}
	if !acceptsOneOf200(kept, keptJobID) {
		t.Fatal("no share out of 200 was accepted on the active job after a refused SetNewPrevHash")
	}

	// A second custom job on the same chain tip makes the first a past job, whose shares
	// are still accepted; one that changes prev_hash, nbits or ntime_start makes it stale.
	customOnTip := func() sv2.SetCustomMiningJob {
		job := makeSetCustomMiningJob(channelsNtime)
		job.CoinbasePrefix = repeatedByte(0x00, 2)
		return job
	}
	sameTip := mustExtended(nil)
	defer sameTip.Destroy()
	if err := sameTip.SetTarget(easyTarget()); err != nil {
		t.Fatalf("SetTarget failed: %v", err)
	}
	firstCustom, err := sameTip.OnSetCustomMiningJob(customOnTip())
	if err != nil {
		t.Fatalf("OnSetCustomMiningJob(first) failed: %v", err)
	}
	secondCustom, err := sameTip.OnSetCustomMiningJob(customOnTip())
	if err != nil {
		t.Fatalf("OnSetCustomMiningJob(second) failed: %v", err)
	}
	if firstCustom == secondCustom {
		t.Fatalf("two custom jobs on the same chain tip share the id %d", firstCustom)
	}
	if past, err := sameTip.GetPastJob(firstCustom); err != nil || past == nil {
		t.Fatalf("a second custom job on the same chain tip did not make the first a past job: (%v, %v)", past, err)
	} else {
		(*past).Destroy()
	}
	if !acceptsOneOf200(sameTip, firstCustom) {
		t.Fatal("no share out of 200 was accepted on a past custom job")
	}
	for _, change := range []struct {
		field string
		apply func(*sv2.SetCustomMiningJob)
	}{
		{"prev_hash", func(job *sv2.SetCustomMiningJob) { job.PrevHash = otherPrevHashBytes() }},
		{"nbits", func(job *sv2.SetCustomMiningJob) { job.Nbits = easyNbits }},
		{"ntime_start", func(job *sv2.SetCustomMiningJob) { job.NtimeStart = channelsNtime + 1 }},
	} {
		otherTip := mustExtended(nil)
		leftCustom, err := otherTip.OnSetCustomMiningJob(customOnTip())
		if err != nil {
			t.Fatalf("OnSetCustomMiningJob failed: %v", err)
		}
		nextCustom := customOnTip()
		change.apply(&nextCustom)
		if _, err := otherTip.OnSetCustomMiningJob(nextCustom); err != nil {
			t.Fatalf("OnSetCustomMiningJob with another %s failed: %v", change.field, err)
		}
		if past, err := otherTip.GetPastJob(leftCustom); err != nil || past != nil {
			t.Fatalf("a custom job with another %s kept the job before it as a past job: (%v, %v)", change.field, past, err)
		}
		if _, reason := submitShare(t, otherTip, leftCustom, 0); !refusedAs(reason, sv2.ShareValidationErrorStale) {
			t.Fatalf("a share on the job a custom job with another %s replaced is not stale: %v", change.field, reason)
		}
		otherTip.Destroy()
	}

	// A standard channel does not take a custom job, which belongs to one extended channel.
	customActive, err := some(sameTip.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob(custom) failed: %v", err)
	}
	defer customActive.Destroy()
	customRefusingStandard, err := standard("test")
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer customRefusingStandard.Destroy()
	if err := customRefusingStandard.OnGroupChannelJob(customActive); !wrapsError[sv2.Sv2ServerStandardChannelErrorStandardJobError](err, sv2.ErrSv2StandardJobErrorInvalidJobOrigin) {
		t.Fatalf("expected StandardJobError(InvalidJobOrigin) for a custom job handed to a standard channel, got %v", err)
	}

	customRefusingExtended := mustExtended(nil)
	defer customRefusingExtended.Destroy()
	if err := customRefusingExtended.OnGroupChannelJob(customActive); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorInvalidJobOrigin) {
		t.Fatalf("expected InvalidJobOrigin for a custom job handed to another extended channel, got %v", err)
	}
	// Nor a job of another full extranonce size, whose coinbase does not hold together
	// around the standard channel's prefix.
	keptActive, err := some(kept.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob(kept) failed: %v", err)
	}
	defer keptActive.Destroy()
	otherSizeStandard, err := standard("test")
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer otherSizeStandard.Destroy()
	if err := otherSizeStandard.OnGroupChannelJob(keptActive); !wrapsError[sv2.Sv2ServerStandardChannelErrorStandardJobError](err, sv2.ErrSv2StandardJobErrorFailedToCalculateMerkleRoot) {
		t.Fatalf("expected StandardJobError(FailedToCalculateMerkleRoot) for a job of another full extranonce size, got %v", err)
	}

	// activeJobID returns the id of the channel's active job.
	activeJobID := func(channel *sv2.Sv2ExtendedChannelServer) uint32 {
		job, err := some(channel.GetActiveJob())
		if err != nil {
			t.Fatalf("GetActiveJob failed: %v", err)
		}
		defer job.Destroy()
		id, err := job.GetJobId()
		if err != nil {
			t.Fatalf("GetJobId failed: %v", err)
		}
		return id
	}

	// A job keeps the target the channel had when the job was created.
	harderTarget := repeatedByte(0xff, 32)
	harderTarget[31] = 0x3f
	retargeted := mustExtended(nil)
	defer retargeted.Destroy()
	if err := retargeted.SetTarget(easyTarget()); err != nil {
		t.Fatalf("SetTarget(easy) failed: %v", err)
	}
	easyJobID := putOnTip(t, retargeted, prevHashBytes(), channelsNbits)
	if err := retargeted.SetTarget(harderTarget); err != nil {
		t.Fatalf("SetTarget(harder) failed: %v", err)
	}
	if err := retargeted.OnNewTemplate(makeTemplate(false), groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate(future=false) failed: %v", err)
	}
	harderJobID := activeJobID(retargeted)
	if target, err := retargeted.GetJobTarget(easyJobID); err != nil || target == nil || !bytes.Equal(*target, easyTarget()) {
		t.Fatalf("GetJobTarget(job created at the easy target) = (%v, %v), want the easy target", target, err)
	}
	if target, err := retargeted.GetJobTarget(harderJobID); err != nil || target == nil || !bytes.Equal(*target, harderTarget) {
		t.Fatalf("GetJobTarget(job created at the harder target) = (%v, %v), want the harder target", target, err)
	}

	// And so does a job of a standard channel, which tells the target of each by its id.
	stdRetargeted, err := standard("test")
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer stdRetargeted.Destroy()
	// stdActiveJobID returns the id of the standard channel's active job.
	stdActiveJobID := func() uint32 {
		job, err := some(stdRetargeted.GetActiveJob())
		if err != nil {
			t.Fatalf("standard GetActiveJob failed: %v", err)
		}
		defer job.Destroy()
		id, err := job.GetJobId()
		if err != nil {
			t.Fatalf("standard GetJobId failed: %v", err)
		}
		return id
	}
	if err := stdRetargeted.SetTarget(easyTarget()); err != nil {
		t.Fatalf("standard SetTarget(easy) failed: %v", err)
	}
	if err := stdRetargeted.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("standard OnNewTemplate failed: %v", err)
	}
	if err := stdRetargeted.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("standard OnSetNewPrevHash failed: %v", err)
	}
	stdEasyJobID := stdActiveJobID()
	if err := stdRetargeted.SetTarget(harderTarget); err != nil {
		t.Fatalf("standard SetTarget(harder) failed: %v", err)
	}
	if err := stdRetargeted.OnNewTemplate(makeTemplate(false), groupOutputs); err != nil {
		t.Fatalf("standard OnNewTemplate(future=false) failed: %v", err)
	}
	stdHarderJobID := stdActiveJobID()
	stdEasyJobTarget, err := stdRetargeted.GetJobTarget(stdEasyJobID)
	if err != nil {
		t.Fatalf("standard GetJobTarget failed: %v", err)
	}
	stdHarderJobTarget, err := stdRetargeted.GetJobTarget(stdHarderJobID)
	if err != nil {
		t.Fatalf("standard GetJobTarget failed: %v", err)
	}
	stdUnknownJobTarget, err := stdRetargeted.GetJobTarget(12345)
	if err != nil {
		t.Fatalf("standard GetJobTarget failed: %v", err)
	}
	if stdEasyJobTarget == nil || !bytes.Equal(*stdEasyJobTarget, easyTarget()) ||
		stdHarderJobTarget == nil || !bytes.Equal(*stdHarderJobTarget, harderTarget) ||
		stdUnknownJobTarget != nil {
		t.Fatal("a standard job did not keep the target the channel had when it was created")
	}

	// A standard channel's batch with one accepted share is closed before it is full, once.
	stdAccepted := false
	for n := uint32(0); n < 200 && !stdAccepted; n++ {
		_, err := stdRetargeted.ValidateShare(sv2.SubmitSharesStandard{
			ChannelId: 2, SequenceNumber: n, JobId: stdHarderJobID, Nonce: n, Ntime: channelsNtime, Version: channelsVersion,
		})
		if err != nil && !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorShareValidationFailed) {
			t.Fatalf("standard ValidateShare failed without a reason: %v", err)
		}
		stdAccepted = err == nil
	}
	if !stdAccepted {
		t.Fatal("no share out of 200 was accepted on the standard channel")
	}
	stdAccounting, err := stdRetargeted.GetShareAccounting()
	if err != nil {
		t.Fatalf("standard GetShareAccounting failed: %v", err)
	}
	if stdAccounting.ShouldAcknowledge() {
		t.Fatal("one accepted share fills a standard batch of two")
	}
	stdAccounting.Destroy()
	if needed, err := stdRetargeted.ClosePartialShareBatch(); err != nil || !needed {
		t.Fatalf("a standard batch with an accepted share needs a SubmitShares.Success: (%v, %v)", needed, err)
	}
	stdAccounting, err = stdRetargeted.GetShareAccounting()
	if err != nil {
		t.Fatalf("standard GetShareAccounting failed: %v", err)
	}
	if stdAccounting.GetLastBatchAccepted() != 1 {
		t.Fatal("the closed standard batch does not report its share")
	}
	stdAccounting.Destroy()
	if needed, err := stdRetargeted.ClosePartialShareBatch(); err != nil || needed {
		t.Fatalf("a standard batch closed already needs no other SubmitShares.Success: (%v, %v)", needed, err)
	}

	// A change of chain tip with the past jobs at their cap makes every one of them stale,
	// the oldest included.
	full := mustExtended(&one)
	defer full.Destroy()
	fullIDs := []uint32{putOnTip(t, full, prevHashBytes(), channelsNbits)}
	for i := 0; i < 2; i++ {
		if err := full.OnNewTemplate(makeTemplate(false), groupOutputs); err != nil {
			t.Fatalf("OnNewTemplate(future=false) failed: %v", err)
		}
		fullIDs = append(fullIDs, activeJobID(full))
	}
	nextTemplate := makeTemplate(true)
	nextTemplate.TemplateId = 7
	if err := full.OnNewTemplate(nextTemplate, groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate(next) failed: %v", err)
	}
	nextTip := setNewPrevHashOn(otherPrevHashBytes(), channelsNbits)
	nextTip.TemplateId = 7
	if err := full.OnSetNewPrevHash(nextTip); err != nil {
		t.Fatalf("OnSetNewPrevHash(next) failed: %v", err)
	}
	for _, staleID := range fullIDs[1:] {
		if _, reason := submitShare(t, full, staleID, 0); !refusedAs(reason, sv2.ShareValidationErrorStale) {
			t.Fatalf("a share on a job of the chain tip the channel left is not stale: %v", reason)
		}
	}

	// A share is bounded by the ntime_start of its job, also when the channel's chain tip
	// has an earlier one: a group's job taken before the channel is told of the new tip.
	aheadGroup, err := group("test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer aheadGroup.Destroy()
	if err := aheadGroup.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("group OnNewTemplate failed: %v", err)
	}
	aheadTip := setNewPrevHashOn(prevHashBytes(), channelsNbits)
	aheadTip.NtimeStart = channelsNtime + 600
	if err := aheadGroup.OnSetNewPrevHash(aheadTip); err != nil {
		t.Fatalf("group OnSetNewPrevHash failed: %v", err)
	}
	aheadJob, err := some(aheadGroup.GetActiveJob())
	if err != nil {
		t.Fatalf("group GetActiveJob failed: %v", err)
	}
	defer aheadJob.Destroy()
	behind := mustExtended(nil)
	defer behind.Destroy()
	if err := behind.SetTarget(easyTarget()); err != nil {
		t.Fatalf("SetTarget failed: %v", err)
	}
	putOnTip(t, behind, prevHashBytes(), channelsNbits)
	if err := behind.OnGroupChannelJob(aheadJob); err != nil {
		t.Fatalf("OnGroupChannelJob(job ahead of the chain tip) failed: %v", err)
	}
	importedJob, err := some(behind.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob(imported) failed: %v", err)
	}
	defer importedJob.Destroy()
	aheadJobID, err := importedJob.GetJobId()
	if err != nil {
		t.Fatalf("GetJobId(imported) failed: %v", err)
	}
	if tip, err := behind.GetChainTip(); err != nil || tip == nil || tip.NtimeStart != channelsNtime {
		t.Fatalf("GetChainTip() = (%v, %v), want the ntime_start the channel was put on", tip, err)
	}
	if ntime, err := importedJob.GetNtimeStart(); err != nil || ntime == nil || *ntime != channelsNtime+600 {
		t.Fatalf("the imported job does not carry an ntime_start past the channel's chain tip: (%v, %v)", ntime, err)
	}
	submitAt := func(ntime, nonce uint32) (sv2.ShareValidationResult, *sv2.ShareValidationError) {
		result, err := behind.ValidateShare(sv2.SubmitSharesExtended{
			ChannelId:      1,
			SequenceNumber: nonce,
			JobId:          aheadJobID,
			Nonce:          nonce,
			Ntime:          ntime,
			Version:        channelsVersion,
			Extranonce:     repeatedByte(0x00, 20),
		})
		if err == nil {
			return result, nil
		}
		var failed *sv2.Sv2ServerExtendedChannelErrorShareValidationFailed
		if !errors.As(err, &failed) {
			t.Fatalf("ValidateShare failed without a reason: %v", err)
		}
		return nil, &failed.Error_
	}
	for n := uint32(0); n < 20; n++ {
		if _, reason := submitAt(channelsNtime+599, n); !refusedAs(reason, sv2.ShareValidationErrorInvalid) {
			t.Fatalf("a share below its job's ntime_start was not refused: %v", reason)
		}
	}
	acceptedAtStart := false
	for n := uint32(0); n < 200 && !acceptedAtStart; n++ {
		_, reason := submitAt(channelsNtime+600, n)
		acceptedAtStart = reason == nil
	}
	if !acceptedAtStart {
		t.Fatal("no share out of 200 was accepted at its job's ntime_start")
	}

	// A custom job's coinbase has a witness when its outputs carry a commitment, and none
	// when they do not.
	witnessed := mustExtended(nil)
	defer witnessed.Destroy()
	activeCoinbasePrefix := func() []byte {
		job, err := some(witnessed.GetActiveJob())
		if err != nil {
			t.Fatalf("GetActiveJob(custom) failed: %v", err)
		}
		defer job.Destroy()
		prefix, err := job.GetCoinbaseTxPrefixWithBip141()
		if err != nil || len(prefix) < 6 {
			t.Fatalf("GetCoinbaseTxPrefixWithBip141() = (%x, %v), want a coinbase prefix", prefix, err)
		}
		return prefix
	}
	if _, err := witnessed.OnSetCustomMiningJob(customOnTip()); err != nil {
		t.Fatalf("OnSetCustomMiningJob(witness commitment) failed: %v", err)
	}
	if prefix := activeCoinbasePrefix(); !bytes.Equal(prefix[4:6], []byte{0x00, 0x01}) {
		t.Fatalf("the coinbase of a custom job with a witness commitment has no witness: %x", prefix[:8])
	}
	bareCustom := customOnTip()
	bareCustom.CoinbaseTxOutputs = append([]byte{1}, bareCustom.CoinbaseTxOutputs[1:32]...)
	if _, err := witnessed.OnSetCustomMiningJob(bareCustom); err != nil {
		t.Fatalf("OnSetCustomMiningJob(no witness commitment) failed: %v", err)
	}
	if prefix := activeCoinbasePrefix(); bytes.Equal(prefix[4:6], []byte{0x00, 0x01}) {
		t.Fatalf("the coinbase of a custom job without a witness commitment has a witness: %x", prefix[:8])
	}

	// The largest finite hashrate opens and updates a channel.
	largest := float32(math.MaxFloat32)
	largestExtended := mustExtended(nil)
	defer largestExtended.Destroy()
	if err := largestExtended.UpdateChannel(largest, nil); err != nil {
		t.Fatalf("extended UpdateChannel(largest finite hashrate) failed: %v", err)
	}
	if got, err := largestExtended.GetNominalHashrate(); err != nil || got != largest {
		t.Fatalf("extended GetNominalHashrate() = (%v, %v), want (%v, nil)", got, err, largest)
	}
	largestStandard, err := standard("test")
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer largestStandard.Destroy()
	if err := largestStandard.UpdateChannel(largest, nil); err != nil {
		t.Fatalf("standard UpdateChannel(largest finite hashrate) failed: %v", err)
	}
	if got, err := largestStandard.GetNominalHashrate(); err != nil || got != largest {
		t.Fatalf("standard GetNominalHashrate() = (%v, %v), want (%v, nil)", got, err, largest)
	}
	largestPrefix, err := standardAllocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer largestPrefix.Destroy()
	openedAtLargest, err := sv2.NewSv2StandardChannelServer(2, "test", largestPrefix, easyTarget(), largest, 2, 1.0, "test", nil)
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer(largest finite hashrate) failed: %v", err)
	}
	defer openedAtLargest.Destroy()
	largestExtendedPrefix, err := extendedAllocator.AllocateExtended(20)
	if err != nil {
		t.Fatalf("AllocateExtended failed: %v", err)
	}
	defer largestExtendedPrefix.Destroy()
	extendedAtLargest, err := sv2.NewSv2ExtendedChannelServer(1, "test", largestExtendedPrefix, easyTarget(), largest, true, 20, 2, 1.0, "test", nil)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer(largest finite hashrate) failed: %v", err)
	}
	defer extendedAtLargest.Destroy()

	// An extended job hands out the merkle path of its template.
	templatePath := [][]byte{repeatedByte(0x11, 32), repeatedByte(0x22, 32)}
	pathed := mustExtended(nil)
	defer pathed.Destroy()
	pathedTemplate := makeTemplate(true)
	pathedTemplate.MerklePath = templatePath
	if err := pathed.OnNewTemplate(pathedTemplate, groupOutputs); err != nil {
		t.Fatalf("OnNewTemplate(merkle path) failed: %v", err)
	}
	if err := pathed.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)); err != nil {
		t.Fatalf("OnSetNewPrevHash failed: %v", err)
	}
	pathedJob, err := some(pathed.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob(merkle path) failed: %v", err)
	}
	defer pathedJob.Destroy()
	if path, err := pathedJob.GetMerklePath(); err != nil || len(path) != 2 || !bytes.Equal(path[0], templatePath[0]) || !bytes.Equal(path[1], templatePath[1]) {
		t.Fatalf("an extended job does not hand out the merkle path of its template: (%x, %v)", path, err)
	}

	// An expected share rate that is not one is refused when the channel is opened.
	for _, rate := range []float32{float32(math.NaN()), float32(math.Inf(1)), 0.0, -1.0} {
		ratePrefix, err := extendedAllocator.AllocateExtended(20)
		if err != nil {
			t.Fatalf("AllocateExtended failed: %v", err)
		}
		_, err = sv2.NewSv2ExtendedChannelServer(1, "test", ratePrefix, easyTarget(), 1.0, true, 20, 2, rate, "test", nil)
		ratePrefix.Destroy()
		if !hasErrorCode[sv2.Sv2ServerExtendedChannelErrorOpenChannelInvalidNominalHashrate](err, "invalid-nominal-hashrate") {
			t.Fatalf("expected OpenChannelInvalidNominalHashrate for an extended channel at a share rate of %v, got %v", rate, err)
		}
		standardRatePrefix, err := standardAllocator.AllocateStandard()
		if err != nil {
			t.Fatalf("AllocateStandard failed: %v", err)
		}
		_, err = sv2.NewSv2StandardChannelServer(2, "test", standardRatePrefix, easyTarget(), 1.0, 2, rate, "test", nil)
		standardRatePrefix.Destroy()
		if !hasErrorCode[sv2.Sv2ServerStandardChannelErrorOpenChannelInvalidNominalHashrate](err, "invalid-nominal-hashrate") {
			t.Fatalf("expected OpenChannelInvalidNominalHashrate for a standard channel at a share rate of %v, got %v", rate, err)
		}
	}

	// The coinbase of a block found on a standard channel carries the prefix of its job,
	// also after the channel was given a prefix of another length.
	allocator8, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 8, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(8) failed: %v", err)
	}
	defer allocator8.Destroy()
	allocator12, err := sv2.NewSv2ExtranonceAllocator([]byte{0xee}, 12, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator(12) failed: %v", err)
	}
	defer allocator12.Destroy()
	prefix8, _ := allocator8.AllocateStandard()
	defer prefix8.Destroy()
	rotated, err := sv2.NewSv2StandardChannelServer(2, "test", prefix8, easyTarget(), 1.0, 2, 1.0, "test", nil)
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer(rotated) failed: %v", err)
	}
	defer rotated.Destroy()
	if err := rotated.OnNewTemplate(makeTemplate(true), groupOutputs); err != nil {
		t.Fatalf("rotated OnNewTemplate failed: %v", err)
	}
	if err := rotated.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), easyNbits)); err != nil {
		t.Fatalf("rotated OnSetNewPrevHash failed: %v", err)
	}
	rotatedJob, err := some(rotated.GetActiveJob())
	if err != nil {
		t.Fatalf("rotated GetActiveJob failed: %v", err)
	}
	rotatedJobID, _ := rotatedJob.GetJobId()
	rotatedJob.Destroy()
	jobPrefix, _ := rotated.GetExtranoncePrefix()
	prefix12, _ := allocator12.AllocateStandard()
	defer prefix12.Destroy()
	if err := rotated.SetExtranoncePrefix(prefix12); err != nil {
		t.Fatalf("rotated SetExtranoncePrefix failed: %v", err)
	}
	channelPrefix, _ := rotated.GetExtranoncePrefix()
	if len(jobPrefix) != 8 || len(channelPrefix) != 12 {
		t.Fatalf("prefix lengths = (%d, %d), want (8, 12)", len(jobPrefix), len(channelPrefix))
	}
	// The prefix the channel left stays allocated while a job that uses it accepts shares.
	if count, err := allocator8.AllocatedCount(); err != nil || count != 1 {
		t.Fatalf("AllocatedCount() with a live job on the prefix the channel left = (%d, %v), want (1, nil)", count, err)
	}
	var found *sv2.ShareValidationResultBlockFound
	for n := uint32(0); n < 200 && found == nil; n++ {
		result, err := rotated.ValidateShare(sv2.SubmitSharesStandard{ChannelId: 2, SequenceNumber: n, JobId: rotatedJobID, Nonce: n, Ntime: channelsNtime, Version: channelsVersion})
		var refused *sv2.Sv2ServerStandardChannelErrorShareValidationFailed
		if errors.As(err, &refused) {
			continue
		}
		if err != nil {
			t.Fatalf("standard ValidateShare failed without a reason: %v", err)
		}
		if block, ok := result.(sv2.ShareValidationResultBlockFound); ok {
			found = &block
		}
	}
	if found == nil {
		t.Fatal("no block out of 200 nonces on the standard channel")
	}
	if !bytes.Contains(found.Coinbase, append([]byte{8}, jobPrefix...)) || bytes.Contains(found.Coinbase, channelPrefix) {
		t.Fatalf("the coinbase of a found block does not carry the prefix of its job: %x", found.Coinbase)
	}

	// The channel tells whether it remembers a share.
	rotatedAccounting, _ := rotated.GetShareAccounting()
	defer rotatedAccounting.Destroy()
	if !rotatedAccounting.IsShareSeen(found.ShareHash) {
		t.Fatal("the channel does not remember the share it accepted")
	}
	if rotatedAccounting.IsShareSeen(repeatedByte(0x00, 32)) || rotatedAccounting.IsShareSeen([]byte{0x01}) {
		t.Fatal("the channel remembers a share it was not given")
	}
	// Once that job is stale its prefix is released, and stays reserved like the one of
	// a closed channel.
	if err := rotated.OnSetNewPrevHash(setNewPrevHashOn(otherPrevHashBytes(), easyNbits)); err != nil {
		t.Fatalf("rotated OnSetNewPrevHash failed: %v", err)
	}
	if count, err := allocator8.AllocatedCount(); err != nil || count != 0 {
		t.Fatalf("AllocatedCount() once the job is stale = (%d, %v), want (0, nil)", count, err)
	}
	if count, err := allocator8.ReservedCount(); err != nil || count != 1 {
		t.Fatalf("ReservedCount() once the job is stale = (%d, %v), want (1, nil)", count, err)
	}
}
