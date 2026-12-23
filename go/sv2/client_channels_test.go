package sv2_test

import (
	"bytes"
	"errors"
	"maps"
	"math"
	"slices"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// The jobs come from server channels, so what a client channel validates is checked against
// what the server channel that sent the job accepts.

const twoHours uint32 = 2 * 60 * 60

// hardTarget is met by no hash.
func hardTarget() []byte {
	target := repeatedByte(0x00, 32)
	target[0] = 0x01
	return target
}

// val returns the value of a call that is not expected to fail, and panics when it does, so
// that several calls can be read in one condition.
func val[T any](v T, err error) T {
	if err != nil {
		panic(err)
	}
	return v
}

func sortedIDs(ids []uint32) []uint32 {
	slices.Sort(ids)
	return ids
}

func clientExtendedJobIDs(jobs []sv2.Sv2ClientExtendedJob) []uint32 {
	ids := []uint32{}
	for _, job := range jobs {
		ids = append(ids, job.JobMessage.JobId)
	}
	return ids
}

func clientStandardJobIDs(jobs []sv2.Sv2ClientStandardJob) []uint32 {
	ids := []uint32{}
	for _, job := range jobs {
		ids = append(ids, job.JobMessage.JobId)
	}
	return ids
}

// serverShareHash is the hash of a share a server channel accepted.
func serverShareHash(result sv2.ShareValidationResult) []byte {
	switch accepted := result.(type) {
	case sv2.ShareValidationResultValid:
		return accepted.ShareHash
	case sv2.ShareValidationResultBlockFound:
		return accepted.ShareHash
	}
	return nil
}

// clientVerdict is the result of a share a client channel validated, or the reason and the
// error code of one it refused.
type clientVerdict struct {
	result sv2.Sv2ClientShareValidationResult
	reason *sv2.Sv2ClientShareValidationError
	code   *string
}

func (v clientVerdict) validated() bool {
	return v.reason == nil
}

func (v clientVerdict) refusedAs(want sv2.Sv2ClientShareValidationError) bool {
	return v.reason != nil && *v.reason == want
}

func (v clientVerdict) shareHash() []byte {
	switch validated := v.result.(type) {
	case sv2.Sv2ClientShareValidationResultValid:
		return validated.ShareHash
	case sv2.Sv2ClientShareValidationResultBlockFound:
		return validated.ShareHash
	}
	return nil
}

func TestClientChannels(t *testing.T) {
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	expect := func(want, err error, what string) {
		t.Helper()
		if !errors.Is(err, want) {
			t.Fatalf("%s: expected %v, got %v", what, want, err)
		}
	}

	allocator := func(totalExtranonceLen uint32) *sv2.Sv2ExtranonceAllocator {
		return val(sv2.NewSv2ExtranonceAllocator([]byte{0xff}, totalExtranonceLen, 256, 0, testSeed(t)))
	}
	extendedAllocator := allocator(22)
	defer extendedAllocator.Destroy()
	standardAllocator := allocator(22)
	defer standardAllocator.Destroy()

	extendedServer := func() *sv2.Sv2ExtendedChannelServer {
		prefix := val(extendedAllocator.AllocateExtended(20))
		defer prefix.Destroy()
		server := val(sv2.NewSv2ExtendedChannelServer(1, "test", prefix, easyTarget(), 1.0, true, 20, 2, 1.0, "test", nil))
		must(server.SetTarget(easyTarget()))
		return server
	}
	standardServer := func() *sv2.Sv2StandardChannelServer {
		prefix := val(standardAllocator.AllocateStandard())
		defer prefix.Destroy()
		server := val(sv2.NewSv2StandardChannelServer(2, "test", prefix, easyTarget(), 1.0, 2, 1.0, "test", nil))
		must(server.SetTarget(easyTarget()))
		return server
	}
	extendedClient := func(prefix, target []byte, versionRolling bool, maxPastJobs *uint32) (*sv2.Sv2ExtendedChannelClient, error) {
		wire := val(sv2.Sv2ExtranoncePrefixFromWire(prefix))
		defer wire.Destroy()
		return sv2.NewSv2ExtendedChannelClient(1, "miner", wire, target, 1.0, versionRolling, 20, maxPastJobs)
	}
	standardClient := func(prefix, target []byte, maxPastJobs *uint32) (*sv2.Sv2StandardChannelClient, error) {
		wire := val(sv2.Sv2ExtranoncePrefixFromWire(prefix))
		defer wire.Destroy()
		return sv2.NewSv2StandardChannelClient(2, "miner", wire, target, 1.0, maxPastJobs)
	}
	prevHashMining := func(channelID, jobID uint32, prevHash []byte, nbits uint32) sv2.SetNewPrevHashMining {
		return sv2.SetNewPrevHashMining{ChannelId: channelID, JobId: jobID, PrevHash: prevHash, NtimeStart: channelsNtime, Nbits: nbits}
	}
	tip := func(prevHash []byte) sv2.Sv2ChainTip {
		return sv2.Sv2ChainTip{PrevHash: prevHash, Nbits: channelsNbits, NtimeStart: channelsNtime}
	}
	// A job of another id with the coinbase of `like`.
	extendedJob := func(jobID uint32, ntimeStart *uint32, like sv2.NewExtendedMiningJob) sv2.NewExtendedMiningJob {
		like.JobId = jobID
		like.NtimeStart = ntimeStart
		return like
	}
	standardJob := func(jobID uint32, ntimeStart *uint32, like sv2.NewMiningJob) sv2.NewMiningJob {
		like.JobId = jobID
		like.NtimeStart = ntimeStart
		return like
	}
	extendedShare := func(jobID, nonce, ntime, version uint32) sv2.SubmitSharesExtended {
		return sv2.SubmitSharesExtended{
			ChannelId: 1, SequenceNumber: nonce, JobId: jobID, Nonce: nonce, Ntime: ntime, Version: version,
			Extranonce: repeatedByte(0x00, 20),
		}
	}
	standardShare := func(jobID, nonce, ntime, version uint32) sv2.SubmitSharesStandard {
		return sv2.SubmitSharesStandard{ChannelId: 2, SequenceNumber: nonce, JobId: jobID, Nonce: nonce, Ntime: ntime, Version: version}
	}
	// submit takes what ValidateShare returned: the result of a validated share, or the
	// reason of a refused one.
	submit := func(result sv2.Sv2ClientShareValidationResult, err error) clientVerdict {
		t.Helper()
		if err == nil {
			return clientVerdict{result: result}
		}
		var extended *sv2.Sv2ClientExtendedChannelErrorShareValidationFailed
		if errors.As(err, &extended) {
			return clientVerdict{reason: &extended.Error_, code: extended.ErrorCode}
		}
		var standard *sv2.Sv2ClientStandardChannelErrorShareValidationFailed
		if errors.As(err, &standard) {
			return clientVerdict{reason: &standard.Error_, code: standard.ErrorCode}
		}
		t.Fatalf("ValidateShare failed without a reason: %v", err)
		return clientVerdict{}
	}
	refusalCode := func(result sv2.Sv2ClientShareValidationResult, err error) *string {
		t.Helper()
		verdict := submit(result, err)
		if verdict.validated() {
			t.Fatal("the share was not refused")
		}
		return verdict.code
	}
	// anyOf200 reports whether one nonce out of 200 does.
	anyOf200 := func(try func(n uint32) bool) bool {
		for n := uint32(0); n < 200; n++ {
			if try(n) {
				return true
			}
		}
		return false
	}
	atTip := channelsNtime
	belowTip := channelsNtime - 1
	one := uint32(1)

	// --- the prefix a client channel takes ---

	_, err := sv2.Sv2ExtranoncePrefixFromWire(repeatedByte(0x00, 33))
	expect(sv2.ErrSv2ExtranonceAllocatorErrorExceedsMaxLength, err, "wire prefix of 33 bytes")
	wire := val(sv2.Sv2ExtranoncePrefixFromWire([]byte{0x01, 0x02, 0x03}))
	defer wire.Destroy()
	if !bytes.Equal(val(wire.AsBytes()), []byte{0x01, 0x02, 0x03}) || val(wire.Len()) != 3 || val(wire.UpstreamPrefixLen()) != 3 || val(wire.IsEmpty()) {
		t.Fatal("a wire prefix does not read back as given")
	}
	// A server channel does not take it, and leaves it in the object.
	_, err = sv2.NewSv2ExtendedChannelServer(1, "test", wire, easyTarget(), 1.0, true, 20, 2, 1.0, "test", nil)
	expect(sv2.ErrSv2ServerExtendedChannelErrorFailedToConsumeExtranoncePrefix, err, "server channel with a wire prefix")
	if !bytes.Equal(val(wire.AsBytes()), []byte{0x01, 0x02, 0x03}) {
		t.Fatal("a server channel consumed a wire prefix it refused")
	}
	wireChannel, err := sv2.NewSv2StandardChannelClient(2, "miner", wire, easyTarget(), 1.0, nil)
	must(err)
	defer wireChannel.Destroy()
	// The channel consumed it.
	_, err = wire.AsBytes()
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixAlreadyConsumed, err, "wire prefix given to a channel")
	_, err = sv2.NewSv2StandardChannelClient(2, "miner", wire, easyTarget(), 1.0, nil)
	expect(sv2.ErrSv2ClientStandardChannelErrorFailedToConsumeExtranoncePrefix, err, "standard client channel with a consumed prefix")

	// --- extended channel: what it is created with ---

	_, err = extendedClient([]byte{0x01, 0x02}, repeatedByte(0x00, 32), true, nil)
	expect(sv2.ErrSv2ClientExtendedChannelErrorInvalidTarget, err, "extended client channel with a zero target")
	_, err = extendedClient([]byte{0x01, 0x02}, repeatedByte(0xff, 31), true, nil)
	expect(sv2.ErrSv2ClientExtendedChannelErrorBadTarget, err, "extended client channel with a target of 31 bytes")
	// The prefix and the rollable extranonce have 32 bytes between them.
	full, err := extendedClient(repeatedByte(0x01, 12), easyTarget(), true, nil)
	must(err)
	defer full.Destroy()
	_, err = extendedClient(repeatedByte(0x01, 13), easyTarget(), true, nil)
	expect(sv2.ErrSv2ClientExtendedChannelErrorNewExtranoncePrefixTooLarge, err, "extended client channel with a full extranonce of 33 bytes")

	server := extendedServer()
	defer server.Destroy()
	prefix := val(server.GetExtranoncePrefix())
	client := val(extendedClient(prefix, easyTarget(), true, nil))
	defer client.Destroy()
	if val(client.GetChannelId()) != 1 ||
		val(client.GetUserIdentity()) != "miner" ||
		!bytes.Equal(val(client.GetExtranoncePrefix()), prefix) ||
		int(val(client.UpstreamPrefixLen())) != len(prefix) ||
		!val(client.IsVersionRolling()) ||
		val(client.GetChainTip()) != nil ||
		val(client.GetFullExtranonceSize()) != 22 ||
		val(client.GetRollableExtranonceSize()) != 20 ||
		!bytes.Equal(val(client.GetTarget()), easyTarget()) ||
		val(client.GetNominalHashrate()) != 1.0 ||
		val(client.GetActiveJob()) != nil ||
		len(val(client.GetFutureJobs())) != 0 ||
		len(val(client.GetPastJobs())) != 0 ||
		len(val(client.GetStaleJobs())) != 0 {
		t.Fatal("a new extended client channel does not read back as created")
	}
	must(client.SetNominalHashrate(2.0))
	if val(client.GetNominalHashrate()) != 2.0 {
		t.Fatal("the nominal hashrate was not set")
	}

	// --- extended channel: a future job, activated by SetNewPrevHash ---

	must(server.OnNewTemplate(makeTemplate(true), []sv2.TxOutput{makeTxOutput()}))
	jobID := *val(server.GetFutureJobIdFromTemplateId(1))
	serverFutureJob := *val(server.GetFutureJob(jobID))
	defer serverFutureJob.Destroy()
	futureMessage := val(serverFutureJob.GetJobMessage())
	must(client.OnNewExtendedMiningJob(futureMessage))
	kept := val(client.GetFutureJob(jobID))
	if kept == nil ||
		val(client.GetFutureJobsCount()) != 1 ||
		kept.JobMessage.NtimeStart != nil ||
		!bytes.Equal(kept.ExtranoncePrefix, prefix) ||
		!bytes.Equal(kept.Target, easyTarget()) ||
		val(client.GetActiveJob()) != nil {
		t.Fatal("the future job is not kept as received")
	}
	// A new target reaches the future jobs.
	must(client.SetTarget(hardTarget()))
	if !bytes.Equal(val(client.GetFutureJob(jobID)).Target, hardTarget()) {
		t.Fatal("the future job did not take the new target")
	}
	expect(sv2.ErrSv2ClientExtendedChannelErrorInvalidTarget, client.SetTarget(repeatedByte(0x00, 32)), "zero target")
	expect(sv2.ErrSv2ClientExtendedChannelErrorBadTarget, client.SetTarget([]byte{0x01}), "target of 1 byte")
	must(client.SetTarget(easyTarget()))

	expect(
		sv2.ErrSv2ClientExtendedChannelErrorJobIdNotFound,
		client.OnSetNewPrevHash(prevHashMining(1, jobID+1, prevHashBytes(), channelsNbits)),
		"SetNewPrevHash for a job the channel does not keep",
	)
	if val(client.GetChainTip()) != nil || val(client.GetFutureJobsCount()) != 1 {
		t.Fatal("a refused SetNewPrevHash changed the channel")
	}
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorFailedToConvertMessage,
		client.OnSetNewPrevHash(prevHashMining(1, jobID, repeatedByte(0x00, 31), channelsNbits)),
		"SetNewPrevHash with a prev_hash of 31 bytes",
	)

	must(server.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)))
	must(client.OnSetNewPrevHash(prevHashMining(1, jobID, prevHashBytes(), channelsNbits)))
	active := val(client.GetActiveJob())
	chainTip := val(client.GetChainTip())
	if active == nil ||
		active.JobMessage.JobId != jobID ||
		active.JobMessage.NtimeStart == nil || *active.JobMessage.NtimeStart != channelsNtime ||
		val(client.GetFutureJobsCount()) != 0 ||
		!bytes.Equal(chainTip.PrevHash, prevHashBytes()) ||
		chainTip.Nbits != channelsNbits ||
		chainTip.NtimeStart != channelsNtime {
		t.Fatal("SetNewPrevHash did not activate the future job")
	}

	// --- extended channel: the shares it validates are the ones the server accepts ---

	agreed := uint32(0)
	var seenNonce uint32
	var seenHash []byte
	for nonce := uint32(0); nonce < 50; nonce++ {
		ours := submit(client.ValidateShare(extendedShare(jobID, nonce, channelsNtime, channelsVersion)))
		theirs, err := server.ValidateShare(extendedShare(jobID, nonce, channelsNtime, channelsVersion))
		if err == nil {
			if _, ok := theirs.(sv2.ShareValidationResultValid); !ok {
				t.Fatal("the server channel found a block at a difficulty no share meets")
			}
		} else {
			var refused *sv2.Sv2ServerExtendedChannelErrorShareValidationFailed
			if !errors.As(err, &refused) {
				t.Fatalf("server ValidateShare failed without a reason: %v", err)
			}
			if refused.Error_ != sv2.ShareValidationErrorDoesNotMeetTarget {
				t.Fatalf("the server channel refused a share as %v", refused.Error_)
			}
		}
		if ours.validated() != (err == nil) {
			t.Fatal("the client and the server channel disagree on a share")
		}
		if ours.validated() {
			valid, ok := ours.result.(sv2.Sv2ClientShareValidationResultValid)
			if !ok || !bytes.Equal(valid.ShareHash, serverShareHash(theirs)) {
				t.Fatal("the client and the server channel disagree on the hash of a share")
			}
			agreed++
			seenNonce, seenHash = nonce, valid.ShareHash
		} else if !ours.refusedAs(sv2.Sv2ClientShareValidationErrorDoesNotMeetTarget) {
			t.Fatal("a share that misses the target is not refused as such")
		}
	}
	if agreed == 0 {
		t.Fatal("no share out of 50 was validated")
	}
	accounting := val(client.GetShareAccounting())
	defer accounting.Destroy()
	if accounting.GetValidatedShares() != agreed ||
		accounting.GetValidatedWorkSum() <= 0 ||
		accounting.GetLastShareSequenceNumber() != seenNonce ||
		!accounting.IsShareSeen(seenHash) ||
		accounting.IsShareSeen(repeatedByte(0x00, 32)) ||
		accounting.IsShareSeen([]byte{0x00}) ||
		accounting.GetBestDiff() <= 0 ||
		accounting.GetBlocksFound() != 0 ||
		accounting.GetAcknowledgedShares() != 0 {
		t.Fatal("the share accounting does not count the validated shares")
	}

	// --- extended channel: what it refuses, and with which code ---

	good := extendedShare(jobID, seenNonce, channelsNtime, channelsVersion)
	if !submit(client.ValidateShare(good)).refusedAs(sv2.Sv2ClientShareValidationErrorDuplicateShare) {
		t.Fatal("a share validated twice is not a duplicate")
	}
	if code := refusalCode(client.ValidateShare(good)); code == nil || *code != "duplicate-share" {
		t.Fatal("a duplicate share does not carry its error code")
	}
	if !submit(client.ValidateShare(extendedShare(jobID+1, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorInvalidJobId) {
		t.Fatal("a share on an unknown job is not refused as such")
	}
	shortExtranonce := extendedShare(jobID, 0, channelsNtime, channelsVersion)
	shortExtranonce.Extranonce = repeatedByte(0x00, 19)
	if !submit(client.ValidateShare(shortExtranonce)).refusedAs(sv2.Sv2ClientShareValidationErrorBadExtranonceSize) {
		t.Fatal("a share with a short extranonce is not refused as such")
	}
	// An extranonce longer than the 32 bytes the message holds does not reach the channel.
	longExtranonce := extendedShare(jobID, 0, channelsNtime, channelsVersion)
	longExtranonce.Extranonce = repeatedByte(0x00, 33)
	_, err = client.ValidateShare(longExtranonce)
	expect(sv2.ErrSv2ClientExtendedChannelErrorFailedToConvertMessage, err, "share with an extranonce of 33 bytes")
	if !submit(client.ValidateShare(extendedShare(jobID, 0, channelsNtime-1, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorInvalid) {
		t.Fatal("a share below the job's ntime_start is not invalid")
	}
	if !submit(client.ValidateShare(extendedShare(jobID, 0, channelsNtime+twoHours+1, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorInvalid) {
		t.Fatal("a share more than two hours past the job's ntime_start is not invalid")
	}
	if !anyOf200(func(n uint32) bool {
		return submit(client.ValidateShare(extendedShare(jobID, n, channelsNtime+twoHours, channelsVersion))).validated()
	}) {
		t.Fatal("no share out of 200 was validated two hours past the job's ntime_start")
	}
	// A bit BIP323 does not leave to the miner.
	if code := refusalCode(client.ValidateShare(extendedShare(jobID, 0, channelsNtime, channelsVersion|1))); code == nil || *code != "invalid-non-rollable-version-bit" {
		t.Fatal("a share that changes a version bit outside the mask does not carry its error code")
	}
	// A bit it does.
	if !anyOf200(func(n uint32) bool {
		return submit(client.ValidateShare(extendedShare(jobID, n, channelsNtime, channelsVersion|0x2000))).validated()
	}) {
		t.Fatal("no share out of 200 was validated with a rolled version")
	}
	laterAccounting := val(client.GetShareAccounting())
	defer laterAccounting.Destroy()
	if laterAccounting.GetValidatedShares() <= agreed {
		t.Fatal("the refused shares aside, the validated ones were not counted")
	}

	// --- extended channel: acknowledgements and rejections from the upstream ---

	must(client.OnShareAcknowledgement(3, 30))
	must(client.OnShareAcknowledgement(1, 10))
	must(client.OnShareRejection("stale-share"))
	must(client.OnShareRejection("stale-share"))
	must(client.OnShareRejection("not a code the crate knows"))
	answered := val(client.GetShareAccounting())
	defer answered.Destroy()
	rejected := map[string]uint32{}
	for _, r := range answered.GetRejectedShares() {
		rejected[r.ErrorCode] = r.Count
	}
	if answered.GetAcknowledgedShares() != 4 ||
		answered.GetAcknowledgedWorkSum() != 40 ||
		answered.GetRejectedSharesCount() != 3 ||
		answered.GetRejectedSharesErrorCount("stale-share") != 2 ||
		answered.GetRejectedSharesErrorCount("unknown") != 1 ||
		answered.GetRejectedSharesErrorCount("not a code the crate knows") != 0 ||
		!maps.Equal(rejected, map[string]uint32{"stale-share": 2, "unknown": 1}) {
		t.Fatal("the share accounting does not count what the upstream answered")
	}

	// --- extended channel: active jobs, past jobs and stale jobs ---

	expect(
		sv2.ErrSv2ClientExtendedChannelErrorJobNtimeStartBelowChainTip,
		client.OnNewExtendedMiningJob(extendedJob(50, &belowTip, futureMessage)),
		"active job below the chain tip's ntime_start",
	)
	if val(client.GetActiveJob()).JobMessage.JobId != jobID {
		t.Fatal("a refused job changed the channel")
	}
	must(client.OnNewExtendedMiningJob(extendedJob(50, &atTip, futureMessage)))
	if val(client.GetActiveJob()).JobMessage.JobId != 50 ||
		val(client.GetPastJob(jobID)) == nil ||
		val(client.GetPastJobsCount()) != 1 ||
		!slices.Equal(clientExtendedJobIDs(val(client.GetPastJobs())), []uint32{jobID}) {
		t.Fatal("a new active job did not make the previous one a past job")
	}
	// A past job still takes shares.
	if !anyOf200(func(n uint32) bool {
		return submit(client.ValidateShare(extendedShare(jobID, n, channelsNtime, channelsVersion|0x4000))).validated()
	}) {
		t.Fatal("no share out of 200 was validated on a past job")
	}

	// A new target leaves the active job and the past jobs theirs.
	must(client.SetTarget(hardTarget()))
	if !bytes.Equal(val(client.GetActiveJob()).Target, easyTarget()) || !bytes.Equal(val(client.GetPastJob(jobID)).Target, easyTarget()) {
		t.Fatal("a new target reached a job that is not a future one")
	}
	must(client.SetTarget(easyTarget()))

	must(client.OnNewExtendedMiningJob(extendedJob(51, nil, futureMessage)))
	must(client.OnSetNewPrevHash(prevHashMining(1, 51, otherPrevHashBytes(), channelsNbits)))
	if val(client.GetActiveJob()).JobMessage.JobId != 51 ||
		val(client.GetPastJobsCount()) != 0 ||
		val(client.GetStaleJobsCount()) != 2 ||
		val(client.GetStaleJob(jobID)) == nil ||
		val(client.GetStaleJob(50)) == nil ||
		!slices.Equal(sortedIDs(clientExtendedJobIDs(val(client.GetStaleJobs()))), sortedIDs([]uint32{jobID, 50})) {
		t.Fatal("SetNewPrevHash did not make the active and past jobs stale")
	}
	if !submit(client.ValidateShare(extendedShare(50, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorStale) {
		t.Fatal("a share on a stale job is not stale")
	}
	if code := refusalCode(client.ValidateShare(extendedShare(50, 0, channelsNtime, channelsVersion))); code == nil || *code != "stale-share" {
		t.Fatal("a stale share does not carry its error code")
	}
	// An active job under the id of a stale one drops the stale one.
	must(client.OnNewExtendedMiningJob(extendedJob(50, &atTip, futureMessage)))
	if val(client.GetStaleJob(50)) != nil || val(client.GetStaleJobsCount()) != 1 {
		t.Fatal("a job installed under the id of a stale job did not drop it")
	}

	// The channel returns to the prev_hash it left: the share validated there is a duplicate.
	must(client.OnNewExtendedMiningJob(extendedJob(jobID, nil, futureMessage)))
	must(client.OnSetNewPrevHash(prevHashMining(1, jobID, prevHashBytes(), channelsNbits)))
	if !submit(client.ValidateShare(good)).refusedAs(sv2.Sv2ClientShareValidationErrorDuplicateShare) {
		t.Fatal("a share validated on a prev_hash is not a duplicate when the channel returns to it")
	}

	// --- extended channel: at most 16 future jobs, and max_past_jobs past jobs ---

	capped := val(extendedClient(prefix, easyTarget(), true, &one))
	defer capped.Destroy()
	for i := uint32(0); i < 17; i++ {
		must(capped.OnNewExtendedMiningJob(extendedJob(100+i, nil, futureMessage)))
	}
	if val(capped.GetFutureJobsCount()) != 16 ||
		val(capped.GetFutureJob(100)) != nil ||
		val(capped.GetFutureJob(116)) == nil ||
		len(val(capped.GetFutureJobs())) != 16 {
		t.Fatal("the 17th future job did not drop the oldest")
	}
	for i := uint32(0); i < 3; i++ {
		must(capped.OnNewExtendedMiningJob(extendedJob(200+i, &atTip, futureMessage)))
	}
	if val(capped.GetPastJobsCount()) != 1 || val(capped.GetPastJob(201)) == nil || val(capped.GetPastJob(200)) != nil {
		t.Fatal("a channel with max_past_jobs of 1 does not keep exactly the last past job")
	}
	// An active job before any chain tip: its shares cannot be validated.
	if !submit(capped.ValidateShare(extendedShare(202, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorNoChainTip) {
		t.Fatal("a share on a channel without a chain tip is not refused as such")
	}
	_, err = capped.ValidateShare(extendedShare(202, 0, channelsNtime, channelsVersion))
	if err == nil {
		t.Fatal("a share on a channel without a chain tip was validated")
	}
	var noChainTip *sv2.Sv2ClientExtendedChannelErrorShareValidationFailed
	if !errors.As(err, &noChainTip) {
		t.Fatal(err)
	}
	if noChainTip.ErrorCode != nil {
		t.Fatal("NoChainTip carries an error code")
	}

	// --- extended channel: the chain tip, set directly ---

	tipped := val(extendedClient(prefix, easyTarget(), true, nil))
	defer tipped.Destroy()
	expect(sv2.ErrSv2ClientExtendedChannelErrorBadChainTip, tipped.SetChainTip(tip(repeatedByte(0x00, 31))), "chain tip with a prev_hash of 31 bytes")
	expect(sv2.ErrSv2ClientExtendedChannelErrorBadChainTip, tipped.OnChainTipUpdate(tip(repeatedByte(0x00, 31))), "chain tip update with a prev_hash of 31 bytes")
	must(tipped.OnNewExtendedMiningJob(extendedJob(1, &atTip, futureMessage)))
	must(tipped.OnNewExtendedMiningJob(extendedJob(2, nil, futureMessage)))
	// A first tip only initializes the channel, and the same tip again changes nothing.
	must(tipped.SetChainTip(tip(prevHashBytes())))
	must(tipped.SetChainTip(tip(prevHashBytes())))
	if val(tipped.GetActiveJob()) == nil || val(tipped.GetFutureJobsCount()) != 1 || !bytes.Equal(val(tipped.GetChainTip()).PrevHash, prevHashBytes()) {
		t.Fatal("a first chain tip did more than initialize the channel")
	}
	// Another one drops the future jobs and makes the active job stale.
	must(tipped.SetChainTip(tip(otherPrevHashBytes())))
	if val(tipped.GetActiveJob()) != nil || val(tipped.GetFutureJobsCount()) != 0 || val(tipped.GetStaleJob(1)) == nil {
		t.Fatal("a different chain tip did not make the active job stale")
	}
	if !submit(tipped.ValidateShare(extendedShare(1, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorStale) {
		t.Fatal("a share on a job a different chain tip made stale is not stale")
	}
	must(tipped.OnNewExtendedMiningJob(extendedJob(3, &atTip, futureMessage)))
	must(tipped.OnChainTipUpdate(tip(prevHashBytes())))
	if val(tipped.GetActiveJob()) != nil || val(tipped.GetStaleJob(3)) == nil || !bytes.Equal(val(tipped.GetChainTip()).PrevHash, prevHashBytes()) {
		t.Fatal("a chain tip update did not make the active job stale")
	}
	if !submit(tipped.ValidateShare(extendedShare(3, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorStale) {
		t.Fatal("a share on a job a chain tip update made stale is not stale")
	}

	// --- extended channel: a block ---

	// The job target is one no hash meets, so every share validated here is a block that
	// misses it.
	finder := val(extendedClient(prefix, hardTarget(), true, nil))
	defer finder.Destroy()
	must(finder.OnNewExtendedMiningJob(extendedJob(1, nil, futureMessage)))
	must(finder.OnSetNewPrevHash(prevHashMining(1, 1, prevHashBytes(), easyNbits)))
	blocks := []sv2.Sv2ClientShareValidationResultBlockFound{}
	for n := uint32(0); n < 200; n++ {
		if block, ok := submit(finder.ValidateShare(extendedShare(1, n, channelsNtime, channelsVersion))).result.(sv2.Sv2ClientShareValidationResultBlockFound); ok {
			blocks = append(blocks, block)
		}
	}
	if len(blocks) == 0 || len(blocks[0].ShareHash) != 32 {
		t.Fatal("no block out of 200 shares at the regtest difficulty")
	}
	finderAccounting := val(finder.GetShareAccounting())
	defer finderAccounting.Destroy()
	if int(finderAccounting.GetBlocksFound()) != len(blocks) || int(finderAccounting.GetValidatedShares()) != len(blocks) {
		t.Fatal("the share accounting does not count the blocks found")
	}
	// Each is credited the network difficulty, which is 2^-31 for 0x207fffff.
	if work := finderAccounting.GetValidatedWorkSum(); math.Abs(work*math.Pow(2, 31)-float64(len(blocks))) > 0.5 {
		t.Fatalf("blocks were not credited the network difficulty: %v", work)
	}

	// --- extended channel: the validated shares it remembers ---

	// The channel remembers 4096 of them: one more drops the oldest, which is then validated
	// again instead of refused as a duplicate.
	forgetful := val(extendedClient(prefix, easyTarget(), true, nil))
	defer forgetful.Destroy()
	must(forgetful.OnNewExtendedMiningJob(extendedJob(1, nil, futureMessage)))
	must(forgetful.OnSetNewPrevHash(prevHashMining(1, 1, prevHashBytes(), channelsNbits)))
	// isRemembered reports whether the channel's share accounting has seen the hash.
	isRemembered := func(shareHash []byte) bool {
		accounting := val(forgetful.GetShareAccounting())
		defer accounting.Destroy()
		return accounting.IsShareSeen(shareHash)
	}
	var firstNonce uint32
	var firstHash []byte
	remembered := 0
	for nonce := uint32(0); nonce < 30_000; nonce++ {
		result := submit(forgetful.ValidateShare(extendedShare(1, nonce, channelsNtime, channelsVersion)))
		if result.validated() {
			remembered++
			if firstHash == nil {
				firstNonce, firstHash = nonce, result.shareHash()
			}
			if remembered == 4096 {
				if !isRemembered(firstHash) {
					t.Fatal("the first of 4096 validated shares is not remembered")
				}
				if !submit(forgetful.ValidateShare(extendedShare(1, firstNonce, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorDuplicateShare) {
					t.Fatal("the first of 4096 validated shares is not a duplicate")
				}
			}
			if remembered == 4097 {
				break
			}
		}
	}
	if remembered != 4097 || isRemembered(firstHash) {
		t.Fatal("the 4097th validated share did not drop the oldest")
	}
	if !submit(forgetful.ValidateShare(extendedShare(1, firstNonce, channelsNtime, channelsVersion))).validated() {
		t.Fatal("a share the channel no longer remembers was not validated again")
	}
	forgetfulAccounting := val(forgetful.GetShareAccounting())
	defer forgetfulAccounting.Destroy()
	if forgetfulAccounting.GetValidatedShares() != 4098 {
		t.Fatal("a share validated again was not counted again")
	}

	// --- extended channel: a job that does not allow version rolling ---

	fixed := val(extendedClient(prefix, easyTarget(), false, nil))
	defer fixed.Destroy()
	must(fixed.OnNewExtendedMiningJob(sv2.NewExtendedMiningJob{
		ChannelId: 1, JobId: 1, NtimeStart: nil, Version: channelsVersion, VersionRollingAllowed: false,
		MerklePath: futureMessage.MerklePath, CoinbaseTxPrefix: futureMessage.CoinbaseTxPrefix,
		CoinbaseTxSuffix: futureMessage.CoinbaseTxSuffix,
	}))
	must(fixed.OnSetNewPrevHash(prevHashMining(1, 1, prevHashBytes(), channelsNbits)))
	if val(fixed.IsVersionRolling()) || val(fixed.GetActiveJob()).JobMessage.VersionRollingAllowed {
		t.Fatal("the job does not read back as one that forbids version rolling")
	}
	if !submit(fixed.ValidateShare(extendedShare(1, 0, channelsNtime, channelsVersion|0x2000))).refusedAs(sv2.Sv2ClientShareValidationErrorVersionRollingNotAllowed) {
		t.Fatal("a rolled version on a job that forbids it is not refused as such")
	}
	// The job decides, not the channel: a job that allows rolling on this channel takes it.
	must(fixed.OnNewExtendedMiningJob(extendedJob(2, &atTip, futureMessage)))
	if !anyOf200(func(n uint32) bool {
		return submit(fixed.ValidateShare(extendedShare(2, n, channelsNtime, channelsVersion|0x2000))).validated()
	}) {
		t.Fatal("no share out of 200 was validated with a rolled version on a job that allows it")
	}

	// --- extended channel: coinbases it cannot use ---

	withCoinbase := func(coinbaseTxPrefix, coinbaseTxSuffix []byte) sv2.NewExtendedMiningJob {
		return sv2.NewExtendedMiningJob{
			ChannelId: 1, JobId: 9, NtimeStart: &atTip, Version: channelsVersion, VersionRollingAllowed: true,
			MerklePath: [][]byte{}, CoinbaseTxPrefix: coinbaseTxPrefix, CoinbaseTxSuffix: coinbaseTxSuffix,
		}
	}

	broken := val(extendedClient(prefix, easyTarget(), true, nil))
	defer broken.Destroy()
	must(broken.SetChainTip(tip(prevHashBytes())))
	for _, unstrippable := range []struct {
		coinbaseTxPrefix []byte
		reason           error
	}{
		{[]byte{0x02, 0x00, 0x00}, sv2.ErrSv2StripBip141ErrorFailedToDeserializeCoinbaseInputs},
		{[]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01}, sv2.ErrSv2StripBip141ErrorUnsupportedBip141Flag},
		{[]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02}, sv2.ErrSv2StripBip141ErrorUnexpectedInputCount},
	} {
		err := broken.OnNewExtendedMiningJob(withCoinbase(unstrippable.coinbaseTxPrefix, repeatedByte(0x00, 4)))
		if err == nil {
			t.Fatal("a coinbase that cannot be stripped was accepted")
		}
		var failed *sv2.Sv2ClientExtendedChannelErrorFailedToTryToStripBip141
		if !errors.As(err, &failed) {
			t.Fatal(err)
		}
		if !errors.Is(failed.Error_, unstrippable.reason) {
			t.Fatalf("a coinbase that cannot be stripped was refused as %v", failed.Error_)
		}
		var unsupported *sv2.Sv2StripBip141ErrorUnsupportedBip141Flag
		if errors.As(failed.Error_, &unsupported) && unsupported.Flag != 2 {
			t.Fatal("the refusal of a BIP141 flag does not carry the flag")
		}
	}
	err = broken.OnNewExtendedMiningJob(withCoinbase([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01}, repeatedByte(0x00, 3)))
	if err == nil {
		t.Fatal("a coinbase with a suffix of 3 bytes was accepted")
	}
	var shortSuffix *sv2.Sv2ClientExtendedChannelErrorFailedToTryToStripBip141
	if !errors.As(err, &shortSuffix) {
		t.Fatal(err)
	}
	if !errors.Is(shortSuffix.Error_, sv2.ErrSv2StripBip141ErrorFailedToDeserializeCoinbaseLockTime) {
		t.Fatalf("a coinbase with a suffix of 3 bytes was refused as %v", shortSuffix.Error_)
	}
	if val(broken.GetActiveJob()) != nil {
		t.Fatal("a refused job changed the channel")
	}
	// Bytes without the BIP141 marker are kept as they are, and no share on them is valid.
	notATransaction := []byte{0x02, 0x00, 0x00, 0x00, 0x01, 0x00, 0x00}
	must(broken.OnNewExtendedMiningJob(withCoinbase(notATransaction, repeatedByte(0x00, 4))))
	if !submit(broken.ValidateShare(extendedShare(9, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorInvalid) {
		t.Fatal("a share on a job whose coinbase is not a transaction is not invalid")
	}
	if code := refusalCode(broken.ValidateShare(extendedShare(9, 0, channelsNtime, channelsVersion))); code == nil || *code != "invalid-share" {
		t.Fatal("an invalid share does not carry its error code")
	}

	// --- extended channel: its extranonce prefix ---

	rotated := val(extendedClient(prefix, easyTarget(), true, nil))
	defer rotated.Destroy()
	must(rotated.OnNewExtendedMiningJob(extendedJob(1, nil, futureMessage)))
	newPrefix := val(sv2.Sv2ExtranoncePrefixFromWire([]byte{0x0a, 0x0b}))
	defer newPrefix.Destroy()
	must(rotated.SetExtranoncePrefix(newPrefix))
	must(rotated.OnNewExtendedMiningJob(extendedJob(2, nil, futureMessage)))
	if !bytes.Equal(val(rotated.GetExtranoncePrefix()), []byte{0x0a, 0x0b}) ||
		!bytes.Equal(val(rotated.GetFutureJob(1)).ExtranoncePrefix, prefix) ||
		!bytes.Equal(val(rotated.GetFutureJob(2)).ExtranoncePrefix, []byte{0x0a, 0x0b}) {
		t.Fatal("a new prefix did not apply to the jobs received after it only")
	}
	tooLong := val(sv2.Sv2ExtranoncePrefixFromWire(repeatedByte(0x01, 13)))
	defer tooLong.Destroy()
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorNewExtranoncePrefixTooLarge,
		rotated.SetExtranoncePrefix(tooLong),
		"prefix that passes 32 bytes with the rollable size",
	)
	// A refused prefix is consumed all the same.
	_, err = tooLong.AsBytes()
	expect(sv2.ErrSv2ExtranonceAllocatorErrorPrefixAlreadyConsumed, err, "refused prefix")
	must(rotated.SetUpstreamExtranoncePrefix(repeatedByte(0x0c, 12)))
	if !bytes.Equal(val(rotated.GetExtranoncePrefix()), repeatedByte(0x0c, 12)) || val(rotated.UpstreamPrefixLen()) != 12 || val(rotated.GetFullExtranonceSize()) != 32 {
		t.Fatal("the upstream prefix did not replace a wire prefix")
	}
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorNewExtranoncePrefixTooLarge,
		rotated.SetUpstreamExtranoncePrefix(repeatedByte(0x0c, 13)),
		"upstream prefix that passes 32 bytes with the rollable size",
	)
	if !bytes.Equal(val(rotated.GetExtranoncePrefix()), repeatedByte(0x0c, 12)) {
		t.Fatal("a refused upstream prefix changed the channel")
	}

	// A prefix an allocator produced keeps its local bytes, and its slot while the channel lives.
	proxyAllocator := val(sv2.Sv2ExtranonceAllocatorFromUpstreamPrefix([]byte{0xaa, 0xbb}, []byte{0xcc}, 12, 4, 0, testSeed(t)))
	defer proxyAllocator.Destroy()
	allocated := val(proxyAllocator.AllocateExtended(4))
	defer allocated.Destroy()
	local := val(allocated.AsBytes())[2:]
	proxied := val(sv2.NewSv2ExtendedChannelClient(1, "miner", allocated, easyTarget(), 1.0, true, 4, nil))
	defer proxied.Destroy()
	if val(proxied.UpstreamPrefixLen()) != 2 || !bytes.Equal(val(proxied.GetExtranoncePrefix()), append([]byte{0xaa, 0xbb}, local...)) {
		t.Fatal("an allocated prefix does not read back from the client channel")
	}
	must(proxied.SetUpstreamExtranoncePrefix([]byte{0x01, 0x02, 0x03}))
	if val(proxied.UpstreamPrefixLen()) != 3 || !bytes.Equal(val(proxied.GetExtranoncePrefix()), append([]byte{0x01, 0x02, 0x03}, local...)) {
		t.Fatal("the upstream prefix did not keep the locally allocated bytes")
	}
	if val(proxyAllocator.AllocatedCount()) != 1 {
		t.Fatal("the client channel does not hold its allocator slot")
	}

	// A replaced prefix keeps its slot while a job received under it remains.
	held := val(proxyAllocator.AllocateExtended(4))
	defer held.Destroy()
	holder := val(sv2.NewSv2ExtendedChannelClient(1, "miner", held, easyTarget(), 1.0, true, 4, nil))
	defer holder.Destroy()
	must(holder.OnNewExtendedMiningJob(extendedJob(1, nil, futureMessage)))
	replacement := val(sv2.Sv2ExtranoncePrefixFromWire([]byte{0x01}))
	defer replacement.Destroy()
	must(holder.SetExtranoncePrefix(replacement))
	if val(proxyAllocator.AllocatedCount()) != 2 {
		t.Fatal("a replaced prefix lost its slot while a job received under it remains")
	}
	// A chain tip update drops the future job, and the slot with it.
	must(holder.OnChainTipUpdate(tip(prevHashBytes())))
	if val(holder.GetFutureJobsCount()) != 0 || val(proxyAllocator.AllocatedCount()) != 1 {
		t.Fatal("a replaced prefix kept its slot after its last job was dropped")
	}

	// --- extended channel: a custom job, for a Job Declaration Client ---

	customJob := func(coinbasePrefix []byte, channelID uint32, prevHash []byte) sv2.SetCustomMiningJob {
		job := makeSetCustomMiningJob(channelsNtime)
		job.ChannelId = channelID
		job.PrevHash = prevHash
		job.CoinbasePrefix = coinbasePrefix
		return job
	}
	defaultCustomJob := func() sv2.SetCustomMiningJob {
		return customJob(repeatedByte(0x00, 2), 1, prevHashBytes())
	}
	success := func(jobID, channelID, requestID uint32) sv2.SetCustomMiningJobSuccess {
		return sv2.SetCustomMiningJobSuccess{ChannelId: channelID, RequestId: requestID, JobId: jobID}
	}

	declarator := val(extendedClient(prefix, easyTarget(), false, nil))
	defer declarator.Destroy()
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorNoChainTip,
		declarator.OnSetCustomMiningJobSuccess(defaultCustomJob(), success(77, 1, 1)),
		"custom job on a channel without a chain tip",
	)
	must(declarator.SetChainTip(tip(prevHashBytes())))
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorChannelIdMismatch,
		declarator.OnSetCustomMiningJobSuccess(defaultCustomJob(), success(77, 2, 1)),
		"custom job answered for another channel",
	)
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorChannelIdMismatch,
		declarator.OnSetCustomMiningJobSuccess(customJob(repeatedByte(0x00, 2), 2, prevHashBytes()), success(77, 2, 1)),
		"custom job of another channel",
	)
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorRequestIdMismatch,
		declarator.OnSetCustomMiningJobSuccess(defaultCustomJob(), success(77, 1, 2)),
		"custom job answered for another request",
	)
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorChainTipMismatch,
		declarator.OnSetCustomMiningJobSuccess(customJob(repeatedByte(0x00, 2), 1, otherPrevHashBytes()), success(77, 1, 1)),
		"custom job of another chain tip",
	)
	// The coinbase prefix and the full extranonce have 100 bytes between them.
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorScriptSigSizeTooLarge,
		declarator.OnSetCustomMiningJobSuccess(customJob(repeatedByte(0x00, 79), 1, prevHashBytes()), success(77, 1, 1)),
		"custom job with a coinbase prefix one byte past the scriptSig",
	)
	// Coinbase outputs that are not a list of outputs.
	garbled := customJob([]byte{0x00, 0x00}, 1, prevHashBytes())
	garbled.CoinbaseTxOutputs = []byte{0x05, 0x00}
	expect(
		sv2.ErrSv2ClientExtendedChannelErrorFailedToDeserializeCoinbaseOutputs,
		declarator.OnSetCustomMiningJobSuccess(garbled, success(77, 1, 1)),
		"custom job whose coinbase outputs do not deserialize",
	)
	if val(declarator.GetActiveJob()) != nil {
		t.Fatal("a refused custom job changed the channel")
	}
	must(declarator.OnSetCustomMiningJobSuccess(customJob(repeatedByte(0x00, 78), 1, prevHashBytes()), success(76, 1, 1)))
	must(declarator.OnSetCustomMiningJobSuccess(defaultCustomJob(), success(77, 1, 1)))
	declared := val(declarator.GetActiveJob())
	if declared.JobMessage.JobId != 77 ||
		declared.JobMessage.NtimeStart == nil || *declared.JobMessage.NtimeStart != channelsNtime ||
		declared.JobMessage.VersionRollingAllowed ||
		val(declarator.GetPastJob(76)) == nil {
		t.Fatal("the custom job is not the active job under the id the upstream gave it")
	}
	if !anyOf200(func(n uint32) bool {
		return submit(declarator.ValidateShare(extendedShare(77, n, channelsNtime, channelsVersion))).validated()
	}) {
		t.Fatal("no share out of 200 was validated on a custom job")
	}
	// The job advertises the channel's version rolling, which this channel was opened without.
	if !submit(declarator.ValidateShare(extendedShare(77, 0, channelsNtime, channelsVersion|0x2000))).refusedAs(sv2.Sv2ClientShareValidationErrorVersionRollingNotAllowed) {
		t.Fatal("a rolled version on a custom job of a channel without version rolling is not refused")
	}

	// --- standard channel ---

	_, err = standardClient([]byte{0x01}, repeatedByte(0x00, 32), nil)
	expect(sv2.ErrSv2ClientStandardChannelErrorInvalidTarget, err, "standard client channel with a zero target")
	_, err = standardClient([]byte{0x01}, repeatedByte(0xff, 33), nil)
	expect(sv2.ErrSv2ClientStandardChannelErrorBadTarget, err, "standard client channel with a target of 33 bytes")

	stdServer := standardServer()
	defer stdServer.Destroy()
	stdPrefix := val(stdServer.GetExtranoncePrefix())
	stdClient := val(standardClient(stdPrefix, easyTarget(), nil))
	defer stdClient.Destroy()
	if val(stdClient.GetChannelId()) != 2 ||
		val(stdClient.GetUserIdentity()) != "miner" ||
		!bytes.Equal(val(stdClient.GetExtranoncePrefix()), stdPrefix) ||
		int(val(stdClient.UpstreamPrefixLen())) != len(stdPrefix) ||
		val(stdClient.GetChainTip()) != nil ||
		!bytes.Equal(val(stdClient.GetTarget()), easyTarget()) ||
		val(stdClient.GetNominalHashrate()) != 1.0 ||
		val(stdClient.GetActiveJob()) != nil ||
		len(val(stdClient.GetFutureJobs())) != 0 ||
		len(val(stdClient.GetPastJobs())) != 0 ||
		len(val(stdClient.GetStaleJobs())) != 0 {
		t.Fatal("a new standard client channel does not read back as created")
	}

	must(stdServer.OnNewTemplate(makeTemplate(true), []sv2.TxOutput{makeTxOutput()}))
	stdJobID := *val(stdServer.GetFutureJobIdFromTemplateId(1))
	stdServerFutureJob := *val(stdServer.GetFutureJob(stdJobID))
	defer stdServerFutureJob.Destroy()
	stdMessage := val(stdServerFutureJob.GetJobMessage())
	must(stdClient.OnNewMiningJob(stdMessage))
	stdKept := val(stdClient.GetFutureJob(stdJobID))
	if stdKept == nil ||
		val(stdClient.GetFutureJobsCount()) != 1 ||
		!bytes.Equal(stdKept.JobMessage.MerkleRoot, stdMessage.MerkleRoot) ||
		!bytes.Equal(stdKept.ExtranoncePrefix, stdPrefix) ||
		!bytes.Equal(stdKept.Target, easyTarget()) {
		t.Fatal("the standard future job is not kept as received")
	}
	must(stdClient.SetTarget(hardTarget()))
	if !bytes.Equal(val(stdClient.GetFutureJob(stdJobID)).Target, hardTarget()) {
		t.Fatal("the standard future job did not take the new target")
	}
	expect(sv2.ErrSv2ClientStandardChannelErrorInvalidTarget, stdClient.SetTarget(repeatedByte(0x00, 32)), "zero target")
	must(stdClient.SetTarget(easyTarget()))
	expect(
		sv2.ErrSv2ClientStandardChannelErrorJobIdNotFound,
		stdClient.OnSetNewPrevHash(prevHashMining(2, stdJobID+1, prevHashBytes(), channelsNbits)),
		"SetNewPrevHash for a job the standard channel does not keep",
	)
	expect(
		sv2.ErrSv2ClientStandardChannelErrorFailedToConvertMessage,
		stdClient.OnNewMiningJob(sv2.NewMiningJob{ChannelId: 2, JobId: 1, NtimeStart: nil, Version: channelsVersion, MerkleRoot: repeatedByte(0x00, 31)}),
		"NewMiningJob with a merkle root of 31 bytes",
	)
	must(stdServer.OnSetNewPrevHash(setNewPrevHashOn(prevHashBytes(), channelsNbits)))
	must(stdClient.OnSetNewPrevHash(prevHashMining(2, stdJobID, prevHashBytes(), channelsNbits)))
	stdActive := val(stdClient.GetActiveJob())
	if stdActive.JobMessage.JobId != stdJobID ||
		stdActive.JobMessage.NtimeStart == nil || *stdActive.JobMessage.NtimeStart != channelsNtime ||
		!bytes.Equal(val(stdClient.GetChainTip()).PrevHash, prevHashBytes()) {
		t.Fatal("SetNewPrevHash did not activate the standard future job")
	}

	agreed = 0
	for nonce := uint32(0); nonce < 50; nonce++ {
		ours := submit(stdClient.ValidateShare(standardShare(stdJobID, nonce, channelsNtime, channelsVersion)))
		theirs, err := stdServer.ValidateShare(standardShare(stdJobID, nonce, channelsNtime, channelsVersion))
		if err == nil {
			if _, ok := theirs.(sv2.ShareValidationResultValid); !ok {
				t.Fatal("the standard server channel found a block at a difficulty no share meets")
			}
		} else {
			var refused *sv2.Sv2ServerStandardChannelErrorShareValidationFailed
			if !errors.As(err, &refused) {
				t.Fatalf("standard server ValidateShare failed without a reason: %v", err)
			}
			if refused.Error_ != sv2.ShareValidationErrorDoesNotMeetTarget {
				t.Fatalf("the standard server channel refused a share as %v", refused.Error_)
			}
		}
		if ours.validated() != (err == nil) {
			t.Fatal("the standard client and server channels disagree on a share")
		}
		if ours.validated() {
			valid, ok := ours.result.(sv2.Sv2ClientShareValidationResultValid)
			if !ok || !bytes.Equal(valid.ShareHash, serverShareHash(theirs)) {
				t.Fatal("the standard client and server channels disagree on the hash of a share")
			}
			agreed++
			seenNonce = nonce
		} else if !ours.refusedAs(sv2.Sv2ClientShareValidationErrorDoesNotMeetTarget) {
			t.Fatal("a standard share that misses the target is not refused as such")
		}
	}
	if agreed == 0 {
		t.Fatal("no standard share out of 50 was validated")
	}
	if !submit(stdClient.ValidateShare(standardShare(stdJobID, seenNonce, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorDuplicateShare) {
		t.Fatal("a standard share validated twice is not a duplicate")
	}
	if !submit(stdClient.ValidateShare(standardShare(stdJobID+1, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorInvalidJobId) {
		t.Fatal("a standard share on an unknown job is not refused as such")
	}
	if !submit(stdClient.ValidateShare(standardShare(stdJobID, 0, channelsNtime-1, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorInvalid) {
		t.Fatal("a standard share below the job's ntime_start is not invalid")
	}
	if !submit(stdClient.ValidateShare(standardShare(stdJobID, 0, channelsNtime+twoHours+1, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorInvalid) {
		t.Fatal("a standard share more than two hours past the job's ntime_start is not invalid")
	}
	if code := refusalCode(stdClient.ValidateShare(standardShare(stdJobID, 0, channelsNtime, channelsVersion|1))); code == nil || *code != "invalid-non-rollable-version-bit" {
		t.Fatal("a standard share that changes a version bit outside the mask does not carry its error code")
	}
	if !anyOf200(func(n uint32) bool {
		return submit(stdClient.ValidateShare(standardShare(stdJobID, n, channelsNtime, channelsVersion|0x2000))).validated()
	}) {
		t.Fatal("no standard share out of 200 was validated with a rolled version")
	}

	must(stdClient.OnShareAcknowledgement(2, 20))
	must(stdClient.OnShareRejection("invalid-job-id"))
	must(stdClient.OnShareRejection("whatever"))
	stdAccounting := val(stdClient.GetShareAccounting())
	defer stdAccounting.Destroy()
	if stdAccounting.GetValidatedShares() <= agreed ||
		stdAccounting.GetAcknowledgedShares() != 2 ||
		stdAccounting.GetAcknowledgedWorkSum() != 20 ||
		stdAccounting.GetRejectedSharesCount() != 2 ||
		stdAccounting.GetRejectedSharesErrorCount("invalid-job-id") != 1 ||
		stdAccounting.GetRejectedSharesErrorCount("unknown") != 1 {
		t.Fatal("the standard share accounting does not count what happened")
	}

	expect(
		sv2.ErrSv2ClientStandardChannelErrorJobNtimeStartBelowChainTip,
		stdClient.OnNewMiningJob(standardJob(50, &belowTip, stdMessage)),
		"standard active job below the chain tip's ntime_start",
	)
	must(stdClient.OnNewMiningJob(standardJob(50, &atTip, stdMessage)))
	if val(stdClient.GetActiveJob()).JobMessage.JobId != 50 ||
		val(stdClient.GetPastJob(stdJobID)) == nil ||
		val(stdClient.GetPastJobsCount()) != 1 ||
		!slices.Equal(clientStandardJobIDs(val(stdClient.GetPastJobs())), []uint32{stdJobID}) {
		t.Fatal("a new standard active job did not make the previous one a past job")
	}
	must(stdClient.OnNewMiningJob(standardJob(51, nil, stdMessage)))
	must(stdClient.OnSetNewPrevHash(prevHashMining(2, 51, otherPrevHashBytes(), channelsNbits)))
	if val(stdClient.GetStaleJobsCount()) != 2 ||
		val(stdClient.GetStaleJob(50)) == nil ||
		!slices.Equal(sortedIDs(clientStandardJobIDs(val(stdClient.GetStaleJobs()))), sortedIDs([]uint32{stdJobID, 50})) ||
		val(stdClient.GetPastJobsCount()) != 0 {
		t.Fatal("SetNewPrevHash did not make the standard active and past jobs stale")
	}
	if !submit(stdClient.ValidateShare(standardShare(50, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorStale) {
		t.Fatal("a standard share on a stale job is not stale")
	}

	stdCapped := val(standardClient(stdPrefix, easyTarget(), &one))
	defer stdCapped.Destroy()
	for i := uint32(0); i < 17; i++ {
		must(stdCapped.OnNewMiningJob(standardJob(100+i, nil, stdMessage)))
	}
	if val(stdCapped.GetFutureJobsCount()) != 16 || val(stdCapped.GetFutureJob(100)) != nil || len(val(stdCapped.GetFutureJobs())) != 16 {
		t.Fatal("the 17th standard future job did not drop the oldest")
	}
	for i := uint32(0); i < 3; i++ {
		must(stdCapped.OnNewMiningJob(standardJob(200+i, &atTip, stdMessage)))
	}
	if val(stdCapped.GetPastJobsCount()) != 1 || val(stdCapped.GetPastJob(201)) == nil {
		t.Fatal("a standard channel with max_past_jobs of 1 does not keep exactly the last past job")
	}
	if !submit(stdCapped.ValidateShare(standardShare(202, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorNoChainTip) {
		t.Fatal("a standard share on a channel without a chain tip is not refused as such")
	}
	expect(sv2.ErrSv2ClientStandardChannelErrorBadChainTip, stdCapped.SetChainTip(tip(repeatedByte(0x00, 33))), "standard chain tip with a prev_hash of 33 bytes")
	must(stdCapped.SetChainTip(tip(prevHashBytes())))
	must(stdCapped.SetChainTip(tip(otherPrevHashBytes())))
	if val(stdCapped.GetActiveJob()) != nil || val(stdCapped.GetStaleJob(202)) == nil || val(stdCapped.GetFutureJobsCount()) != 0 {
		t.Fatal("a different chain tip did not make the standard active job stale")
	}
	if !submit(stdCapped.ValidateShare(standardShare(202, 0, channelsNtime, channelsVersion))).refusedAs(sv2.Sv2ClientShareValidationErrorStale) {
		t.Fatal("a standard share on a job a different chain tip made stale is not stale")
	}

	stdFinder := val(standardClient(stdPrefix, easyTarget(), nil))
	defer stdFinder.Destroy()
	must(stdFinder.OnNewMiningJob(standardJob(1, nil, stdMessage)))
	must(stdFinder.OnSetNewPrevHash(prevHashMining(2, 1, prevHashBytes(), easyNbits)))
	if !anyOf200(func(n uint32) bool {
		_, ok := submit(stdFinder.ValidateShare(standardShare(1, n, channelsNtime, channelsVersion))).result.(sv2.Sv2ClientShareValidationResultBlockFound)
		return ok
	}) {
		t.Fatal("no standard block out of 200 shares at the regtest difficulty")
	}
	stdFinderAccounting := val(stdFinder.GetShareAccounting())
	defer stdFinderAccounting.Destroy()
	if stdFinderAccounting.GetBlocksFound() == 0 {
		t.Fatal("the standard share accounting does not count the blocks found")
	}

	stdRotated := val(standardClient([]byte{0x01, 0x02}, easyTarget(), nil))
	defer stdRotated.Destroy()
	must(stdRotated.OnNewMiningJob(standardJob(1, nil, stdMessage)))
	stdNewPrefix := val(sv2.Sv2ExtranoncePrefixFromWire([]byte{0x03, 0x04, 0x05}))
	defer stdNewPrefix.Destroy()
	must(stdRotated.SetExtranoncePrefix(stdNewPrefix))
	must(stdRotated.OnNewMiningJob(standardJob(2, nil, stdMessage)))
	if !bytes.Equal(val(stdRotated.GetFutureJob(1)).ExtranoncePrefix, []byte{0x01, 0x02}) || !bytes.Equal(val(stdRotated.GetFutureJob(2)).ExtranoncePrefix, []byte{0x03, 0x04, 0x05}) {
		t.Fatal("a new standard prefix did not apply to the jobs received after it only")
	}
	must(stdRotated.SetUpstreamExtranoncePrefix(repeatedByte(0x06, 32)))
	if !bytes.Equal(val(stdRotated.GetExtranoncePrefix()), repeatedByte(0x06, 32)) || val(stdRotated.UpstreamPrefixLen()) != 32 {
		t.Fatal("the upstream prefix did not replace a standard wire prefix")
	}
	expect(
		sv2.ErrSv2ClientStandardChannelErrorNewExtranoncePrefixTooLarge,
		stdRotated.SetUpstreamExtranoncePrefix(repeatedByte(0x06, 33)),
		"standard upstream prefix of 33 bytes",
	)

	// --- standard channel: a job of the group it belongs to ---

	groupServer := val(sv2.NewSv2GroupChannelServer(10, 22, true, "test"))
	defer groupServer.Destroy()
	must(groupServer.OnNewTemplate(makeTemplate(true), []sv2.TxOutput{makeTxOutput()}))
	groupJobID := *val(groupServer.GetFutureJobIdFromTemplateId(1))
	groupServerFutureJob := *val(groupServer.GetFutureJob(groupJobID))
	defer groupServerFutureJob.Destroy()
	groupMessage := val(groupServerFutureJob.GetJobMessage())
	// The server channel of the same prefix derives the same merkle root from the group's job.
	memberServer := standardServer()
	defer memberServer.Destroy()
	must(memberServer.OnGroupChannelJob(groupServerFutureJob))
	member := val(standardClient(val(memberServer.GetExtranoncePrefix()), easyTarget(), nil))
	defer member.Destroy()
	must(member.OnNewGroupChannelJob(groupMessage))
	imported := val(member.GetFutureJob(groupJobID))
	memberServerFutureJob := *val(memberServer.GetFutureJob(groupJobID))
	defer memberServerFutureJob.Destroy()
	if imported == nil ||
		imported.JobMessage.ChannelId != 2 ||
		!bytes.Equal(imported.JobMessage.MerkleRoot, val(memberServerFutureJob.GetJobMessage()).MerkleRoot) {
		t.Fatal("the group's job did not become the standard job the server channel has")
	}
	must(member.SetChainTip(tip(prevHashBytes())))
	expect(
		sv2.ErrSv2ClientStandardChannelErrorJobNtimeStartBelowChainTip,
		member.OnNewGroupChannelJob(extendedJob(60, &belowTip, groupMessage)),
		"group job below the chain tip's ntime_start",
	)
	expect(
		sv2.ErrSv2ClientStandardChannelErrorInvalidCoinbase,
		member.OnNewGroupChannelJob(withCoinbase(notATransaction, repeatedByte(0x00, 4))),
		"group job whose coinbase is not a transaction",
	)
	if val(member.GetActiveJob()) != nil || val(member.GetFutureJobsCount()) != 1 {
		t.Fatal("a refused group job changed the standard channel")
	}

	// --- group channel ---

	group := sv2.NewSv2GroupChannelClient(10)
	defer group.Destroy()
	if val(group.GetGroupChannelId()) != 10 ||
		!val(group.IsEmpty()) ||
		len(val(group.GetChannelIds())) != 0 ||
		val(group.GetChannelIdsCount()) != 0 ||
		val(group.GetFullExtranonceSize()) != nil ||
		val(group.GetActiveJob()) != nil ||
		len(val(group.GetFutureJobs())) != 0 {
		t.Fatal("a new group client channel does not read back as created")
	}
	must(group.AddChannelId(1, 22))
	must(group.AddChannelId(2, 22))
	expect(sv2.ErrSv2ClientGroupChannelErrorFullExtranonceSizeMismatch, group.AddChannelId(3, 23), "channel of another full extranonce size")
	groupSize := val(group.GetFullExtranonceSize())
	if !slices.Equal(sortedIDs(val(group.GetChannelIds())), []uint32{1, 2}) ||
		val(group.GetChannelIdsCount()) != 2 ||
		val(group.IsEmpty()) ||
		!val(group.HasChannelId(2)) ||
		val(group.HasChannelId(3)) ||
		groupSize == nil || *groupSize != 22 {
		t.Fatal("the group does not hold the channels added to it")
	}
	must(group.RemoveChannelId(2))
	if val(group.HasChannelId(2)) || !slices.Equal(val(group.GetChannelIds()), []uint32{1}) {
		t.Fatal("the channel was not removed from the group")
	}
	// A new size keeps the channels and is the one a joining channel is checked against.
	must(group.SetFullExtranonceSize(23))
	must(group.AddChannelId(3, 23))
	expect(sv2.ErrSv2ClientGroupChannelErrorFullExtranonceSizeMismatch, group.AddChannelId(4, 22), "channel of the previous full extranonce size")
	groupSize = val(group.GetFullExtranonceSize())
	if groupSize == nil || *groupSize != 23 || !slices.Equal(sortedIDs(val(group.GetChannelIds())), []uint32{1, 3}) {
		t.Fatal("a new full extranonce size did not keep the channels")
	}

	must(group.OnNewExtendedMiningJob(groupMessage))
	groupFutureJobIDs := []uint32{}
	for _, job := range val(group.GetFutureJobs()) {
		groupFutureJobIDs = append(groupFutureJobIDs, job.JobId)
	}
	if val(group.GetFutureJobsCount()) != 1 ||
		val(group.GetFutureJob(groupJobID)) == nil ||
		!bytes.Equal(val(group.GetFutureJob(groupJobID)).CoinbaseTxPrefix, groupMessage.CoinbaseTxPrefix) ||
		!slices.Equal(groupFutureJobIDs, []uint32{groupJobID}) ||
		val(group.GetActiveJob()) != nil {
		t.Fatal("the group does not keep its future job as received")
	}
	expect(
		sv2.ErrSv2ClientGroupChannelErrorJobIdNotFound,
		group.OnSetNewPrevHash(prevHashMining(10, groupJobID+1, prevHashBytes(), channelsNbits)),
		"SetNewPrevHash for a job the group does not keep",
	)
	expect(
		sv2.ErrSv2ClientGroupChannelErrorFailedToConvertMessage,
		group.OnSetNewPrevHash(prevHashMining(10, groupJobID, repeatedByte(0x00, 31), channelsNbits)),
		"group SetNewPrevHash with a prev_hash of 31 bytes",
	)
	if val(group.GetFutureJobsCount()) != 1 {
		t.Fatal("a refused SetNewPrevHash changed the group")
	}
	must(group.OnNewExtendedMiningJob(extendedJob(groupJobID+1, nil, groupMessage)))
	must(group.OnSetNewPrevHash(prevHashMining(10, groupJobID, prevHashBytes(), channelsNbits)))
	groupActive := val(group.GetActiveJob())
	if groupActive.JobId != groupJobID ||
		groupActive.NtimeStart == nil || *groupActive.NtimeStart != channelsNtime ||
		val(group.GetFutureJobsCount()) != 0 {
		t.Fatal("SetNewPrevHash did not activate the group's future job")
	}
	must(group.OnNewExtendedMiningJob(extendedJob(70, &atTip, groupMessage)))
	if val(group.GetActiveJob()).JobId != 70 {
		t.Fatal("a job with an ntime_start is not the group's active job")
	}
	for i := uint32(0); i < 17; i++ {
		must(group.OnNewExtendedMiningJob(extendedJob(100+i, nil, groupMessage)))
	}
	if val(group.GetFutureJobsCount()) != 16 || val(group.GetFutureJob(100)) != nil || val(group.GetFutureJob(116)) == nil {
		t.Fatal("the 17th future job of the group did not drop the oldest")
	}
}
