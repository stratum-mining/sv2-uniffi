package sv2_test

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

const (
	channelsNtime   uint32 = 1746839905
	channelsNbits   uint32 = 503543726
	channelsVersion uint32 = 536870912
)

func channelsMaxTarget() []byte {
	target := repeatedByte(0xff, 32)
	target[31] = 0x00
	return target
}

func prebuiltJob(message sv2.NewExtendedMiningJob, ntimeStart *uint32) sv2.Sv2PrebuiltJob {
	return sv2.Sv2PrebuiltJob{
		NtimeStart:       ntimeStart,
		Version:          message.Version,
		CoinbaseTxPrefix: message.CoinbaseTxPrefix,
		CoinbaseTxSuffix: message.CoinbaseTxSuffix,
		MerklePath:       [][]byte{},
	}
}

func TestServerChannels(t *testing.T) {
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

	maxPastJobs := uint32(4)
	extendedWithHashrate := func(maxTarget []byte, versionRollingAllowed bool, hashrate float32) (*sv2.Sv2ExtendedChannelServer, error) {
		prefix, err := extendedAllocator.AllocateExtended(20)
		if err != nil {
			t.Fatalf("AllocateExtended failed: %v", err)
		}
		defer prefix.Destroy()
		return sv2.NewSv2ExtendedChannelServer(1, "test", prefix, maxTarget, hashrate, versionRollingAllowed, 20, 2, 1.0, "test", &maxPastJobs)
	}
	extended := func(maxTarget []byte, versionRollingAllowed bool) (*sv2.Sv2ExtendedChannelServer, error) {
		return extendedWithHashrate(maxTarget, versionRollingAllowed, 10_000.0)
	}
	notHashrates := []float32{float32(math.NaN()), float32(math.Inf(1)), -1.0}

	// A zero max target is refused when the channel is opened, and the prefix it was
	// given stays reserved like the one of a closed channel.
	if _, err := extended(repeatedByte(0x00, 32), true); !hasErrorCode[sv2.Sv2ServerExtendedChannelErrorOpenChannelInvalidMaxTarget](err, "max-target-out-of-range") {
		t.Fatalf("expected OpenChannelInvalidMaxTarget for a zero max_target, got %v", err)
	}
	if got, err := extendedAllocator.ReservedCount(); err != nil || got != 1 {
		t.Fatalf("ReservedCount() after a refused channel = (%d, %v), want (1, nil)", got, err)
	}
	if got, err := extendedAllocator.AllocatedCount(); err != nil || got != 0 {
		t.Fatalf("AllocatedCount() after a refused channel = (%d, %v), want (0, nil)", got, err)
	}
	for _, hashrate := range notHashrates {
		if _, err := extendedWithHashrate(channelsMaxTarget(), true, hashrate); !hasErrorCode[sv2.Sv2ServerExtendedChannelErrorOpenChannelInvalidNominalHashrate](err, "invalid-nominal-hashrate") {
			t.Fatalf("expected OpenChannelInvalidNominalHashrate for an extended channel at %v, got %v", hashrate, err)
		}
	}

	channel, err := extended(channelsMaxTarget(), true)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer failed: %v", err)
	}
	defer channel.Destroy()

	// Targets.
	target, _ := channel.GetTarget()
	hashrateTarget, err := channel.GetHashrateTarget()
	if err != nil || !bytes.Equal(hashrateTarget, target) {
		t.Fatalf("GetHashrateTarget() = (%x, %v), want the channel target", hashrateTarget, err)
	}
	if err := channel.SetTarget(repeatedByte(0xff, 32)); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorInvalidTarget) {
		t.Fatalf("expected InvalidTarget for a target above max_target, got %v", err)
	}
	if err := channel.SetTarget(repeatedByte(0x00, 32)); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorInvalidTarget) {
		t.Fatalf("expected InvalidTarget for a zero target, got %v", err)
	}
	zeroTarget := repeatedByte(0x00, 32)
	if err := channel.UpdateChannel(10_000.0, &zeroTarget); !hasErrorCode[sv2.Sv2ServerExtendedChannelErrorUpdateChannelInvalidMaxTarget](err, "max-target-out-of-range") {
		t.Fatalf("expected UpdateChannelInvalidMaxTarget for a zero max target, got %v", err)
	}
	for _, hashrate := range []float32{float32(math.NaN()), float32(math.Inf(1)), -1.0} {
		if err := channel.UpdateChannel(hashrate, nil); !hasErrorCode[sv2.Sv2ServerExtendedChannelErrorUpdateChannelInvalidNominalHashrate](err, "invalid-nominal-hashrate") {
			t.Fatalf("expected UpdateChannelInvalidNominalHashrate for a nominal hashrate of %v, got %v", hashrate, err)
		}
	}
	upstreamTarget := channelsMaxTarget()
	if changed, err := channel.SetUpstreamTarget(&upstreamTarget); err != nil || !changed {
		t.Fatalf("SetUpstreamTarget(easier) = (%v, %v), want (true, nil)", changed, err)
	}
	if got, _ := channel.GetTarget(); !bytes.Equal(got, upstreamTarget) {
		t.Fatalf("GetTarget() = %x, want the easier upstream target", got)
	}
	if got, _ := channel.GetHashrateTarget(); !bytes.Equal(got, hashrateTarget) {
		t.Fatalf("GetHashrateTarget() changed with the upstream target: %x", got)
	}
	// An update of the channel moves its hashrate target and keeps the upstream one applied.
	nominalHashrate, err := channel.GetNominalHashrate()
	if err != nil {
		t.Fatalf("GetNominalHashrate failed: %v", err)
	}
	if err := channel.UpdateChannel(nominalHashrate*1000.0, nil); err != nil {
		t.Fatalf("UpdateChannel to a higher hashrate failed: %v", err)
	}
	if got, err := channel.GetHashrateTarget(); err != nil || bytes.Equal(got, hashrateTarget) {
		t.Fatalf("GetHashrateTarget() = (%x, %v), want another one than before the update", got, err)
	}
	if got, err := channel.GetTarget(); err != nil || !bytes.Equal(got, upstreamTarget) {
		t.Fatalf("GetTarget() = (%x, %v), want the upstream target kept applied", got, err)
	}
	if err := channel.UpdateChannel(nominalHashrate, nil); err != nil {
		t.Fatalf("UpdateChannel back to the nominal hashrate failed: %v", err)
	}
	if got, err := channel.GetHashrateTarget(); err != nil || !bytes.Equal(got, hashrateTarget) {
		t.Fatalf("GetHashrateTarget() = (%x, %v), want the hashrate target of before the update", got, err)
	}
	if got, err := channel.GetTarget(); err != nil || !bytes.Equal(got, upstreamTarget) {
		t.Fatalf("GetTarget() = (%x, %v), want the upstream target kept applied", got, err)
	}
	if changed, err := channel.SetUpstreamTarget(nil); err != nil || !changed {
		t.Fatalf("SetUpstreamTarget(nil) = (%v, %v), want (true, nil)", changed, err)
	}
	if got, _ := channel.GetTarget(); !bytes.Equal(got, hashrateTarget) {
		t.Fatalf("GetTarget() = %x, want the hashrate target", got)
	}

	if stable, err := channel.GetStableHashrate(); err != nil || stable {
		t.Fatalf("GetStableHashrate() = (%v, %v), want (false, nil)", stable, err)
	}
	if err := channel.SetStableHashrate(true); err != nil {
		t.Fatalf("SetStableHashrate failed: %v", err)
	}
	if stable, err := channel.GetStableHashrate(); err != nil || !stable {
		t.Fatalf("GetStableHashrate() = (%v, %v), want (true, nil)", stable, err)
	}

	// A job from a template, activated by its SetNewPrevHash.
	outputs := []sv2.TxOutput{makeTxOutput()}
	if err := channel.OnNewTemplate(makeTemplate(true), outputs); err != nil {
		t.Fatalf("OnNewTemplate failed: %v", err)
	}
	if err := channel.OnSetNewPrevHash(makeSetNewPrevHash(channelsNtime)); err != nil {
		t.Fatalf("OnSetNewPrevHash failed: %v", err)
	}
	templateJob, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed: %v", err)
	}
	defer templateJob.Destroy()
	templateJobID, _ := templateJob.GetJobId()
	if origin, err := templateJob.GetJobOrigin(); err != nil {
		t.Fatalf("GetJobOrigin failed: %v", err)
	} else if _, ok := origin.(sv2.Sv2JobOriginNewTemplate); !ok {
		t.Fatalf("GetJobOrigin() = %T, want Sv2JobOriginNewTemplate", origin)
	}
	if ntime, err := templateJob.GetNtimeStart(); err != nil || ntime == nil || *ntime != channelsNtime {
		t.Fatalf("GetNtimeStart() = (%v, %v), want the chain tip's", ntime, err)
	}
	target, _ = channel.GetTarget()
	if jobTarget, err := channel.GetJobTarget(templateJobID); err != nil || jobTarget == nil || !bytes.Equal(*jobTarget, target) {
		t.Fatalf("GetJobTarget(active) = (%v, %v), want the channel target", jobTarget, err)
	}
	if jobTarget, err := channel.GetJobTarget(12345); err != nil || jobTarget != nil {
		t.Fatalf("GetJobTarget(unknown) = (%v, %v), want (nil, nil)", jobTarget, err)
	}

	// A prebuilt job carries the bytes of a NewExtendedMiningJob as given.
	message, err := templateJob.GetJobMessage()
	if err != nil {
		t.Fatalf("GetJobMessage failed: %v", err)
	}
	belowTip := channelsNtime - 1
	if _, err := channel.OnPrebuiltJob(prebuiltJob(message, &belowTip)); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorJobNtimeStartBelowChainTip) {
		t.Fatalf("expected JobNtimeStartBelowChainTip, got %v", err)
	}
	notACoinbase := prebuiltJob(message, nil)
	notACoinbase.CoinbaseTxPrefix = []byte{0x01}
	notACoinbase.CoinbaseTxSuffix = []byte{0x02}
	if _, err := channel.OnPrebuiltJob(notACoinbase); !wrapsError[sv2.Sv2ServerExtendedChannelErrorJobFactoryError](err, sv2.ErrSv2JobFactoryErrorInvalidPrebuiltCoinbase) {
		t.Fatalf("expected JobFactoryError(InvalidPrebuiltCoinbase), got %v", err)
	}
	// A transaction that deserializes but spends an output is not a coinbase either.
	nullOutpoint := append(repeatedByte(0x00, 32), repeatedByte(0xff, 4)...)
	if count := bytes.Count(message.CoinbaseTxPrefix, nullOutpoint); count != 1 {
		t.Fatalf("the coinbase prefix holds %d null outpoints, want 1", count)
	}
	spending := prebuiltJob(message, nil)
	spending.CoinbaseTxPrefix = bytes.Replace(message.CoinbaseTxPrefix, nullOutpoint, append([]byte{0x01}, nullOutpoint[1:]...), 1)
	if _, err := channel.OnPrebuiltJob(spending); !wrapsError[sv2.Sv2ServerExtendedChannelErrorJobFactoryError](err, sv2.ErrSv2JobFactoryErrorInvalidPrebuiltCoinbase) {
		t.Fatalf("expected JobFactoryError(InvalidPrebuiltCoinbase) for a transaction that spends an output, got %v", err)
	}
	shortHash := prebuiltJob(message, nil)
	shortHash.MerklePath = [][]byte{repeatedByte(0x00, 31)}
	if _, err := channel.OnPrebuiltJob(shortHash); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorBadPrebuiltJob) {
		t.Fatalf("expected BadPrebuiltJob, got %v", err)
	}

	aboveTip := channelsNtime + 1
	activeJobID, err := channel.OnPrebuiltJob(prebuiltJob(message, &aboveTip))
	if err != nil {
		t.Fatalf("OnPrebuiltJob(active) failed: %v", err)
	}
	activeJob, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed: %v", err)
	}
	defer activeJob.Destroy()
	if id, _ := activeJob.GetJobId(); id != activeJobID {
		t.Fatalf("active job id = %d, want %d", id, activeJobID)
	}
	if origin, err := activeJob.GetJobOrigin(); err != nil {
		t.Fatalf("GetJobOrigin failed: %v", err)
	} else if _, ok := origin.(sv2.Sv2JobOriginPrebuilt); !ok {
		t.Fatalf("GetJobOrigin() = %T, want Sv2JobOriginPrebuilt", origin)
	}
	if activeMessage, err := activeJob.GetJobMessage(); err != nil || !bytes.Equal(activeMessage.CoinbaseTxPrefix, message.CoinbaseTxPrefix) {
		t.Fatalf("a prebuilt job does not carry its bytes as given: %v", err)
	}
	if past, err := channel.GetPastJob(templateJobID); err != nil || past == nil {
		t.Fatalf("GetPastJob(replaced job) = (%v, %v), want a job", past, err)
	} else {
		(*past).Destroy()
	}

	futureJobID, err := channel.OnPrebuiltJob(prebuiltJob(message, nil))
	if err != nil {
		t.Fatalf("OnPrebuiltJob(future) failed: %v", err)
	}
	if job, err := channel.GetFutureJob(futureJobID); err != nil || job == nil {
		t.Fatalf("GetFutureJob(prebuilt) = (%v, %v), want a job", job, err)
	} else {
		future, err := (*job).IsFuture()
		(*job).Destroy()
		if err != nil || !future {
			t.Fatalf("a prebuilt job without an ntime_start IsFuture() = (%v, %v), want (true, nil)", future, err)
		}
	}
	reversedPrevHash := prevHashBytes()
	for i, j := 0, len(reversedPrevHash)-1; i < j; i, j = i+1, j-1 {
		reversedPrevHash[i], reversedPrevHash[j] = reversedPrevHash[j], reversedPrevHash[i]
	}
	nextTip := sv2.Sv2ChainTip{PrevHash: reversedPrevHash, Nbits: channelsNbits, NtimeStart: channelsNtime + 600}
	if err := channel.ActivateFutureJob(12345, nextTip); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorJobIdNotFound) {
		t.Fatalf("expected JobIdNotFound, got %v", err)
	}
	if err := channel.ActivateFutureJob(futureJobID, sv2.Sv2ChainTip{PrevHash: []byte{0x00}, Nbits: channelsNbits, NtimeStart: channelsNtime}); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorBadChainTip) {
		t.Fatalf("expected BadChainTip, got %v", err)
	}
	if err := channel.ActivateFutureJob(futureJobID, nextTip); err != nil {
		t.Fatalf("ActivateFutureJob failed: %v", err)
	}
	if job, err := some(channel.GetActiveJob()); err != nil {
		t.Fatalf("GetActiveJob after ActivateFutureJob failed: %v", err)
	} else {
		id, _ := job.GetJobId()
		job.Destroy()
		if id != futureJobID {
			t.Fatalf("active job id after ActivateFutureJob = %d, want %d", id, futureJobID)
		}
	}
	if tip, err := channel.GetChainTip(); err != nil || tip == nil || !bytes.Equal(tip.PrevHash, reversedPrevHash) {
		t.Fatalf("GetChainTip() = (%v, %v), want the new chain tip", tip, err)
	}
	if past, err := channel.GetPastJob(activeJobID); err != nil || past != nil {
		t.Fatalf("GetPastJob after the tip change = (%v, %v), want (nil, nil)", past, err)
	}

	// Share validation: what is refused comes with the code for SubmitShares.Error, and
	// is counted.
	refused := func(what string, jobID, ntime, version uint32, reason sv2.ShareValidationError, errorCode string) {
		t.Helper()
		_, err := channel.ValidateShare(sv2.SubmitSharesExtended{
			ChannelId:      1,
			SequenceNumber: 0,
			JobId:          jobID,
			Nonce:          0,
			Ntime:          ntime,
			Version:        version,
			Extranonce:     repeatedByte(0x00, 20),
		})
		var failed *sv2.Sv2ServerExtendedChannelErrorShareValidationFailed
		if !errors.As(err, &failed) {
			t.Fatalf("%s: expected ShareValidationFailed, got %v", what, err)
		}
		if failed.Error_ != reason || failed.ErrorCode == nil || *failed.ErrorCode != errorCode {
			t.Fatalf("%s: refused as (%v, %v), want (%v, %q)", what, failed.Error_, failed.ErrorCode, reason, errorCode)
		}
	}
	tipNtime := channelsNtime + 600
	refused("unknown job", 12345, tipNtime, channelsVersion, sv2.ShareValidationErrorInvalidJobId, "invalid-job-id")
	refused("job of the previous chain tip", activeJobID, tipNtime, channelsVersion, sv2.ShareValidationErrorStale, "stale-share")
	refused("ntime below the job's ntime_start", futureJobID, tipNtime-1, channelsVersion, sv2.ShareValidationErrorInvalid, "invalid-share")
	refused("ntime more than 2 hours past the job's ntime_start", futureJobID, tipNtime+7201, channelsVersion, sv2.ShareValidationErrorInvalid, "invalid-share")
	refused("version bit outside the BIP323 mask", futureJobID, tipNtime, channelsVersion^1, sv2.ShareValidationErrorInvalid, "invalid-non-rollable-version-bit")

	accounting, err := channel.GetShareAccounting()
	if err != nil {
		t.Fatalf("GetShareAccounting failed: %v", err)
	}
	defer accounting.Destroy()
	if got := accounting.GetRejectedSharesCount(); got != 5 {
		t.Fatalf("GetRejectedSharesCount() = %d, want 5", got)
	}
	if got := accounting.GetRejectedSharesErrorCount("invalid-share"); got != 2 {
		t.Fatalf("GetRejectedSharesErrorCount(invalid-share) = %d, want 2", got)
	}
	rejected := map[string]uint32{}
	for _, entry := range accounting.GetRejectedShares() {
		rejected[entry.ErrorCode] = entry.Count
	}
	wantRejected := map[string]uint32{"invalid-job-id": 1, "stale-share": 1, "invalid-share": 2, "invalid-non-rollable-version-bit": 1}
	if len(rejected) != len(wantRejected) {
		t.Fatalf("GetRejectedShares() = %v, want %v", rejected, wantRejected)
	}
	for code, count := range wantRejected {
		if rejected[code] != count {
			t.Fatalf("GetRejectedShares() = %v, want %v", rejected, wantRejected)
		}
	}
	if accounting.IsSeenSharesBudgetExhausted() {
		t.Fatal("the seen shares budget is exhausted without an accepted share")
	}
	if needed, err := channel.ClosePartialShareBatch(); err != nil || needed {
		t.Fatalf("ClosePartialShareBatch() = (%v, %v), want (false, nil)", needed, err)
	}

	// Group channel.
	group, err := sv2.NewSv2GroupChannelServer(10, 22, true, "test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer failed: %v", err)
	}
	defer group.Destroy()
	if empty, err := group.IsEmpty(); err != nil || !empty {
		t.Fatalf("IsEmpty() = (%v, %v), want (true, nil)", empty, err)
	}
	if count, err := group.GetChannelIdsCount(); err != nil || count != 0 {
		t.Fatalf("GetChannelIdsCount() on a new group = (%d, %v), want (0, nil)", count, err)
	}
	if err := group.AddChannelId(1, 22); err != nil {
		t.Fatalf("AddChannelId failed: %v", err)
	}
	if count, err := group.GetChannelIdsCount(); err != nil || count != 1 {
		t.Fatalf("GetChannelIdsCount() = (%d, %v), want (1, nil)", count, err)
	}
	if empty, err := group.IsEmpty(); err != nil || empty {
		t.Fatalf("IsEmpty() after AddChannelId = (%v, %v), want (false, nil)", empty, err)
	}
	if has, err := group.HasChannelId(1); err != nil || !has {
		t.Fatalf("HasChannelId(1) = (%v, %v), want (true, nil)", has, err)
	}
	if has, err := group.HasChannelId(2); err != nil || has {
		t.Fatalf("HasChannelId(2) = (%v, %v), want (false, nil)", has, err)
	}
	atTip := channelsNtime
	if _, err := group.OnPrebuiltJob(prebuiltJob(message, &atTip)); !errors.Is(err, sv2.ErrSv2ServerGroupChannelErrorChainTipNotSet) {
		t.Fatalf("expected ChainTipNotSet, got %v", err)
	}
	groupJobID, err := group.OnPrebuiltJob(prebuiltJob(message, nil))
	if err != nil {
		t.Fatalf("group OnPrebuiltJob failed: %v", err)
	}
	if err := group.ActivateFutureJob(12345, nextTip); !errors.Is(err, sv2.ErrSv2ServerGroupChannelErrorJobIdNotFound) {
		t.Fatalf("expected JobIdNotFound on the group, got %v", err)
	}
	if err := group.ActivateFutureJob(groupJobID, nextTip); err != nil {
		t.Fatalf("group ActivateFutureJob failed: %v", err)
	}
	activeGroupJob, err := some(group.GetActiveJob())
	if err != nil {
		t.Fatalf("group GetActiveJob failed: %v", err)
	}
	defer activeGroupJob.Destroy()
	if id, _ := activeGroupJob.GetJobId(); id != groupJobID {
		t.Fatalf("group active job id = %d, want %d", id, groupJobID)
	}
	if tip, err := group.GetChainTip(); err != nil || tip == nil || tip.NtimeStart != channelsNtime+600 {
		t.Fatalf("group GetChainTip() = (%v, %v), want ntime_start %d", tip, err, channelsNtime+600)
	}

	// An extended channel refuses a group job that allows version rolling when it does not.
	strict, err := extended(channelsMaxTarget(), false)
	if err != nil {
		t.Fatalf("NewSv2ExtendedChannelServer(strict) failed: %v", err)
	}
	defer strict.Destroy()
	looseJob, err := some(channel.GetActiveJob())
	if err != nil {
		t.Fatalf("GetActiveJob failed: %v", err)
	}
	defer looseJob.Destroy()
	if err := strict.OnGroupChannelJob(looseJob); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorGroupJobVersionRollingNotAllowed) {
		t.Fatalf("expected GroupJobVersionRollingNotAllowed, got %v", err)
	}

	// The upstream's bytes replace the front of the channel's prefix, which keeps the rest.
	localPrefix, _ := strict.GetExtranoncePrefix()
	withUpstream := append([]byte{0x01, 0x02}, localPrefix...)
	if err := strict.SetUpstreamExtranoncePrefix([]byte{0x01, 0x02}); err != nil {
		t.Fatalf("SetUpstreamExtranoncePrefix failed: %v", err)
	}
	if got, err := strict.GetExtranoncePrefix(); err != nil || !bytes.Equal(got, withUpstream) {
		t.Fatalf("GetExtranoncePrefix() = (%x, %v), want %x", got, err, withUpstream)
	}
	if got, err := strict.GetFullExtranonceSize(); err != nil || got != 24 {
		t.Fatalf("GetFullExtranonceSize() = (%d, %v), want (24, nil)", got, err)
	}
	if err := strict.SetUpstreamExtranoncePrefix(repeatedByte(0x00, 12)); !errors.Is(err, sv2.ErrSv2ServerExtendedChannelErrorExtranoncePrefixTooLarge) {
		t.Fatalf("expected ExtranoncePrefixTooLarge for an extranonce past 32 bytes, got %v", err)
	}
	if got, _ := strict.GetExtranoncePrefix(); !bytes.Equal(got, withUpstream) {
		t.Fatalf("a refused upstream prefix changed the channel: %x", got)
	}

	// Standard channel.
	standardChannel := func(maxTarget []byte, hashrate float32) (*sv2.Sv2StandardChannelServer, error) {
		prefix, err := standardAllocator.AllocateStandard()
		if err != nil {
			t.Fatalf("AllocateStandard failed: %v", err)
		}
		defer prefix.Destroy()
		return sv2.NewSv2StandardChannelServer(2, "test", prefix, maxTarget, hashrate, 2, 1.0, "test", nil)
	}
	if _, err := standardChannel(repeatedByte(0x00, 32), 10_000.0); !hasErrorCode[sv2.Sv2ServerStandardChannelErrorOpenChannelInvalidMaxTarget](err, "max-target-out-of-range") {
		t.Fatalf("expected OpenChannelInvalidMaxTarget for a standard channel with a zero max_target, got %v", err)
	}
	for _, hashrate := range notHashrates {
		if _, err := standardChannel(channelsMaxTarget(), hashrate); !hasErrorCode[sv2.Sv2ServerStandardChannelErrorOpenChannelInvalidNominalHashrate](err, "invalid-nominal-hashrate") {
			t.Fatalf("expected OpenChannelInvalidNominalHashrate for a standard channel at %v, got %v", hashrate, err)
		}
	}
	standard, err := standardChannel(channelsMaxTarget(), 10_000.0)
	if err != nil {
		t.Fatalf("NewSv2StandardChannelServer failed: %v", err)
	}
	defer standard.Destroy()
	if err := standard.SetTarget(repeatedByte(0xff, 32)); !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorInvalidTarget) {
		t.Fatalf("expected InvalidTarget for a standard target above max_target, got %v", err)
	}
	if err := standard.SetTarget(repeatedByte(0x00, 32)); !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorInvalidTarget) {
		t.Fatalf("expected InvalidTarget for a standard target of zero, got %v", err)
	}
	if err := standard.UpdateChannel(10_000.0, &zeroTarget); !hasErrorCode[sv2.Sv2ServerStandardChannelErrorUpdateChannelInvalidMaxTarget](err, "max-target-out-of-range") {
		t.Fatalf("expected UpdateChannelInvalidMaxTarget for a standard zero max target, got %v", err)
	}
	for _, hashrate := range notHashrates {
		if err := standard.UpdateChannel(hashrate, nil); !hasErrorCode[sv2.Sv2ServerStandardChannelErrorUpdateChannelInvalidNominalHashrate](err, "invalid-nominal-hashrate") {
			t.Fatalf("expected UpdateChannelInvalidNominalHashrate for a standard UpdateChannel at %v, got %v", hashrate, err)
		}
	}
	// A standard channel's prefix is the whole extranonce, so it has no room for more.
	standardPrefixBytes, _ := standard.GetExtranoncePrefix()
	if err := standard.SetUpstreamExtranoncePrefix([]byte{0x01}); !errors.Is(err, sv2.ErrSv2ServerStandardChannelErrorExtranoncePrefixTooLarge) {
		t.Fatalf("expected ExtranoncePrefixTooLarge on a standard channel, got %v", err)
	}
	if got, _ := standard.GetExtranoncePrefix(); !bytes.Equal(got, standardPrefixBytes) {
		t.Fatalf("a refused upstream prefix changed the standard channel: %x", got)
	}
	if err := standard.OnNewTemplate(makeTemplate(true), outputs); err != nil {
		t.Fatalf("standard OnNewTemplate failed: %v", err)
	}
	if err := standard.OnSetNewPrevHash(makeSetNewPrevHash(channelsNtime)); err != nil {
		t.Fatalf("standard OnSetNewPrevHash failed: %v", err)
	}
	standardJob, err := some(standard.GetActiveJob())
	if err != nil {
		t.Fatalf("standard GetActiveJob failed: %v", err)
	}
	defer standardJob.Destroy()
	if origin, err := standardJob.GetJobOrigin(); err != nil {
		t.Fatalf("standard GetJobOrigin failed: %v", err)
	} else if _, ok := origin.(sv2.Sv2JobOriginNewTemplate); !ok {
		t.Fatalf("standard GetJobOrigin() = %T, want Sv2JobOriginNewTemplate", origin)
	}
	if version, err := standardJob.GetVersion(); err != nil || version != channelsVersion {
		t.Fatalf("standard GetVersion() = (%d, %v), want (%d, nil)", version, err, channelsVersion)
	}
	if ntime, err := standardJob.GetNtimeStart(); err != nil || ntime == nil || *ntime != channelsNtime {
		t.Fatalf("standard GetNtimeStart() = (%v, %v), want the chain tip's", ntime, err)
	}
	if prefix, err := standardJob.GetCoinbaseTxPrefix(); err != nil || len(prefix) == 0 {
		t.Fatalf("standard GetCoinbaseTxPrefix() = (%x, %v), want bytes", prefix, err)
	}
	if suffix, err := standardJob.GetCoinbaseTxSuffix(); err != nil || len(suffix) == 0 {
		t.Fatalf("standard GetCoinbaseTxSuffix() = (%x, %v), want bytes", suffix, err)
	}
	standardJobID, _ := standardJob.GetJobId()
	standardRefused := func(what string, ntime, version uint32, errorCode string) {
		t.Helper()
		_, err := standard.ValidateShare(sv2.SubmitSharesStandard{
			ChannelId:      2,
			SequenceNumber: 0,
			JobId:          standardJobID,
			Nonce:          0,
			Ntime:          ntime,
			Version:        version,
		})
		var failed *sv2.Sv2ServerStandardChannelErrorShareValidationFailed
		if !errors.As(err, &failed) {
			t.Fatalf("%s: expected ShareValidationFailed, got %v", what, err)
		}
		if failed.Error_ != sv2.ShareValidationErrorInvalid || failed.ErrorCode == nil || *failed.ErrorCode != errorCode {
			t.Fatalf("%s: refused as (%v, %v), want (Invalid, %q)", what, failed.Error_, failed.ErrorCode, errorCode)
		}
	}
	standardRefused("standard ntime below the job's ntime_start", channelsNtime-1, channelsVersion, "invalid-share")
	standardRefused("standard ntime more than 2 hours past the job's ntime_start", channelsNtime+7201, channelsVersion, "invalid-share")
	standardRefused("standard version bit outside the BIP323 mask", channelsNtime, channelsVersion^1, "invalid-non-rollable-version-bit")
	standardAccounting, err := standard.GetShareAccounting()
	if err != nil {
		t.Fatalf("standard GetShareAccounting failed: %v", err)
	}
	defer standardAccounting.Destroy()
	if got := standardAccounting.GetRejectedSharesCount(); got != 3 {
		t.Fatalf("standard GetRejectedSharesCount() = %d, want 3", got)
	}
	standardTarget, _ := standard.GetTarget()
	if jobTarget, err := standard.GetJobTarget(standardJobID); err != nil || jobTarget == nil || !bytes.Equal(*jobTarget, standardTarget) {
		t.Fatalf("standard GetJobTarget(active) = (%v, %v), want the channel target", jobTarget, err)
	}
	if got, err := standard.GetHashrateTarget(); err != nil || !bytes.Equal(got, standardTarget) {
		t.Fatalf("standard GetHashrateTarget() = (%x, %v), want the channel target", got, err)
	}
	if changed, err := standard.SetUpstreamTarget(nil); err != nil || changed {
		t.Fatalf("standard SetUpstreamTarget(nil) = (%v, %v), want (false, nil)", changed, err)
	}
	if needed, err := standard.ClosePartialShareBatch(); err != nil || needed {
		t.Fatalf("standard ClosePartialShareBatch() = (%v, %v), want (false, nil)", needed, err)
	}
	// An upstream target is kept applied across an update of the channel, as on an
	// extended channel.
	standardHashrateTarget, err := standard.GetHashrateTarget()
	if err != nil {
		t.Fatalf("standard GetHashrateTarget failed: %v", err)
	}
	if changed, err := standard.SetUpstreamTarget(&upstreamTarget); err != nil || !changed {
		t.Fatalf("standard SetUpstreamTarget(easier) = (%v, %v), want (true, nil)", changed, err)
	}
	if got, err := standard.GetTarget(); err != nil || !bytes.Equal(got, upstreamTarget) {
		t.Fatalf("standard GetTarget() = (%x, %v), want the easier upstream target", got, err)
	}
	standardHashrate, err := standard.GetNominalHashrate()
	if err != nil {
		t.Fatalf("standard GetNominalHashrate failed: %v", err)
	}
	if err := standard.UpdateChannel(standardHashrate*1000.0, nil); err != nil {
		t.Fatalf("standard UpdateChannel to a higher hashrate failed: %v", err)
	}
	if got, err := standard.GetHashrateTarget(); err != nil || bytes.Equal(got, standardHashrateTarget) {
		t.Fatalf("standard GetHashrateTarget() = (%x, %v), want another one than before the update", got, err)
	}
	if got, err := standard.GetTarget(); err != nil || !bytes.Equal(got, upstreamTarget) {
		t.Fatalf("standard GetTarget() = (%x, %v), want the upstream target kept applied", got, err)
	}
	if err := standard.UpdateChannel(standardHashrate, nil); err != nil {
		t.Fatalf("standard UpdateChannel back to the nominal hashrate failed: %v", err)
	}
	if changed, err := standard.SetUpstreamTarget(nil); err != nil || !changed {
		t.Fatalf("standard SetUpstreamTarget(nil) = (%v, %v), want (true, nil)", changed, err)
	}
	if got, err := standard.GetTarget(); err != nil || !bytes.Equal(got, standardHashrateTarget) {
		t.Fatalf("standard GetTarget() = (%x, %v), want the hashrate target", got, err)
	}
	if err := standard.SetStableHashrate(true); err != nil {
		t.Fatalf("standard SetStableHashrate failed: %v", err)
	}
	if stable, err := standard.GetStableHashrate(); err != nil || !stable {
		t.Fatalf("standard GetStableHashrate() = (%v, %v), want (true, nil)", stable, err)
	}

	// The bytes of a prebuilt job leave room for the channel's full extranonce, which is
	// 32 bytes on this channel.
	group32, err := sv2.NewSv2GroupChannelServer(11, 32, true, "test")
	if err != nil {
		t.Fatalf("NewSv2GroupChannelServer(32) failed: %v", err)
	}
	defer group32.Destroy()
	if err := group32.OnNewTemplate(makeTemplate(true), outputs); err != nil {
		t.Fatalf("group32 OnNewTemplate failed: %v", err)
	}
	group32JobID, err := group32.GetFutureJobIdFromTemplateId(1)
	if err != nil || group32JobID == nil {
		t.Fatalf("group32 GetFutureJobIdFromTemplateId = (%v, %v)", group32JobID, err)
	}
	job32, err := group32.GetFutureJob(*group32JobID)
	if err != nil || job32 == nil {
		t.Fatalf("group32 GetFutureJob = (%v, %v)", job32, err)
	}
	defer (*job32).Destroy()
	message32, err := (*job32).GetJobMessage()
	if err != nil {
		t.Fatalf("group32 GetJobMessage failed: %v", err)
	}
	standardPrebuiltID, err := standard.OnPrebuiltJob(prebuiltJob(message32, nil))
	if err != nil {
		t.Fatalf("standard OnPrebuiltJob failed: %v", err)
	}
	if err := standard.ActivateFutureJob(standardPrebuiltID, nextTip); err != nil {
		t.Fatalf("standard ActivateFutureJob failed: %v", err)
	}
	prebuiltStandardJob, err := some(standard.GetActiveJob())
	if err != nil {
		t.Fatalf("standard GetActiveJob failed: %v", err)
	}
	defer prebuiltStandardJob.Destroy()
	if origin, err := prebuiltStandardJob.GetJobOrigin(); err != nil {
		t.Fatalf("standard GetJobOrigin failed: %v", err)
	} else if _, ok := origin.(sv2.Sv2JobOriginPrebuilt); !ok {
		t.Fatalf("standard GetJobOrigin() = %T, want Sv2JobOriginPrebuilt", origin)
	}
}
