package sv2_test

import (
	"bytes"
	"encoding/hex"
	"errors"
	"math"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// (2^256 - 1 - 6000) / 6001, the target of 1000 H/s at 10 shares per minute, little-endian.
const target1000Hs10Spm = "354451ff0f99bceb0a006f364451ff0f99bceb0a006f364451ff0f99bceb0a00"

// The variable difficulty state, the conversions between a hashrate and a target, the merkle
// root computations, the deserialization of outputs and the stripping of BIP141 data.
func TestChannelUtilities(t *testing.T) {
	check := func(condition bool, what string) {
		t.Helper()
		if !condition {
			t.Fatal(what)
		}
	}
	expect := func(target error, err error, what string) {
		t.Helper()
		if !errors.Is(err, target) {
			t.Fatalf("%s: expected %v, got %v", what, target, err)
		}
	}
	must := func(err error) {
		t.Helper()
		if err != nil {
			t.Fatal(err)
		}
	}
	merklePath := [][]byte{repeatedByte(0x11, 32), repeatedByte(0x22, 32)}
	noPath := [][]byte{}
	template := makeTemplate(true)
	template.MerklePath = merklePath
	outputs := []sv2.TxOutput{makeTxOutput()}

	// --- the conversions between a hashrate and a target ---

	target := val(sv2.Sv2HashRateToTarget(1000.0, 10.0))
	check(hex.EncodeToString(target) == target1000Hs10Spm, "the target of 1000 H/s at 10 shares per minute")
	check(val(sv2.Sv2HashRateFromTarget(target, 10.0)) == 1000.0, "the hashrate of that target at 10 shares per minute")
	_, err := sv2.Sv2HashRateToTarget(math.NaN(), 10.0)
	expect(sv2.ErrSv2HashRateToTargetErrorNonFiniteInput, err, "target of a hashrate that is not a number")
	_, err = sv2.Sv2HashRateToTarget(1000.0, math.Inf(1))
	expect(sv2.ErrSv2HashRateToTargetErrorNonFiniteInput, err, "target at an infinite share rate")
	_, err = sv2.Sv2HashRateToTarget(1000.0, 0.0)
	expect(sv2.ErrSv2HashRateToTargetErrorDivisionByZero, err, "target at a share rate of zero")
	_, err = sv2.Sv2HashRateToTarget(-1.0, 10.0)
	expect(sv2.ErrSv2HashRateToTargetErrorNegativeInput, err, "target of a negative hashrate")
	_, err = sv2.Sv2HashRateToTarget(1000.0, -1.0)
	expect(sv2.ErrSv2HashRateToTargetErrorNegativeInput, err, "target at a negative share rate")
	_, err = sv2.Sv2HashRateFromTarget(target[:31], 10.0)
	expect(sv2.ErrSv2InputErrorInvalidTarget, err, "hashrate of a target of 31 bytes")
	_, err = sv2.Sv2HashRateFromTarget(target, 0.0)
	expect(sv2.ErrSv2InputErrorDivisionByZero, err, "hashrate at a share rate of zero")
	_, err = sv2.Sv2HashRateFromTarget(target, 6001.0)
	expect(sv2.ErrSv2InputErrorDivisionByZero, err, "hashrate at a share rate past 6000")
	_, err = sv2.Sv2HashRateFromTarget(target, -1.0)
	expect(sv2.ErrSv2InputErrorNegativeInput, err, "hashrate at a negative share rate")
	_, err = sv2.Sv2HashRateFromTarget(repeatedByte(0x00, 32), 10.0)
	expect(sv2.ErrSv2InputErrorArithmeticOverflow, err, "hashrate of a zero target")
	_, err = sv2.Sv2HashRateFromTarget(repeatedByte(0xff, 32), 10.0)
	expect(sv2.ErrSv2InputErrorArithmeticOverflow, err, "hashrate of the highest target")
	// a target of 1 at 60 shares per minute is a hashrate of 2^255, past what fits
	targetOfOne := repeatedByte(0x00, 32)
	targetOfOne[0] = 0x01
	_, err = sv2.Sv2HashRateFromTarget(targetOfOne, 60.0)
	expect(sv2.ErrSv2InputErrorArithmeticOverflow, err, "hashrate past 128 bits")

	// --- the variable difficulty state ---

	vardiff := val(sv2.NewSv2VardiffState())
	defer vardiff.Destroy()
	now := val(vardiff.LastUpdateTimestamp())
	check(now > uint64(channelsNtime), "a new state does not carry the current time")
	check(val(vardiff.SharesSinceLastUpdate()) == 0, "a new state has shares counted")
	check(val(vardiff.MinAllowedHashrate()) == 1.0, "the default minimum hashrate is not 1 H/s")
	withMin := val(sv2.Sv2VardiffStateNewWithMin(5.0))
	defer withMin.Destroy()
	check(val(withMin.MinAllowedHashrate()) == 5.0, "the minimum hashrate given is not kept")
	withNegativeMin := val(sv2.Sv2VardiffStateNewWithMin(-1.0))
	defer withNegativeMin.Destroy()
	check(val(withNegativeMin.MinAllowedHashrate()) == 1.0, "a negative minimum hashrate does not fall back to the default")
	must(vardiff.SetSharesSinceLastUpdate(10))
	must(vardiff.IncrementSharesSinceLastUpdate())
	check(val(vardiff.SharesSinceLastUpdate()) == 11, "the shares set and the one added are not counted")
	check(val(vardiff.TryVardiff(1000.0, target, 10.0)) == nil, "an update within 15 seconds of the last one")

	// 600 shares in a minute where 10 were expected: the estimate is capped at three times
	// the hashrate, and the counter is reset.
	must(vardiff.SetTimestampOfLastUpdate(now - 60))
	check(val(vardiff.LastUpdateTimestamp()) == now-60, "the timestamp set is not kept")
	must(vardiff.SetSharesSinceLastUpdate(600))
	estimate := val(vardiff.TryVardiff(1000.0, target, 10.0))
	check(estimate != nil && *estimate == 3000.0, "the estimate of a channel far above its share rate")
	check(val(vardiff.SharesSinceLastUpdate()) == 0, "an update did not reset the shares")
	check(val(vardiff.LastUpdateTimestamp()) >= now, "an update did not reset the timestamp")

	// No share in a minute: a third of the hashrate, and not less than the minimum.
	must(vardiff.SetTimestampOfLastUpdate(now - 60))
	estimate = val(vardiff.TryVardiff(300.0, target, 10.0))
	check(estimate != nil && *estimate == 100.0, "the estimate of a channel without shares")
	must(vardiff.SetMinAllowedHashrate(200.0))
	check(val(vardiff.MinAllowedHashrate()) == 200.0, "the minimum hashrate set is not kept")
	must(vardiff.SetTimestampOfLastUpdate(now - 60))
	estimate = val(vardiff.TryVardiff(300.0, target, 10.0))
	check(estimate != nil && *estimate == 200.0, "an estimate below the minimum hashrate")

	// A hashrate that is not finite, or not above the minimum, is taken as the minimum,
	// and so is a minimum set to a value that is not above zero.
	for _, unusable := range []float32{float32(math.Inf(1)), float32(math.NaN()), 0.0} {
		floored := val(sv2.NewSv2VardiffState())
		must(floored.SetTimestampOfLastUpdate(now - 60))
		estimate = val(floored.TryVardiff(unusable, target, 10.0))
		check(estimate != nil && *estimate == 1.0, "the estimate from an unusable hashrate")
		floored.Destroy()
	}
	floored := val(sv2.NewSv2VardiffState())
	defer floored.Destroy()
	must(floored.SetMinAllowedHashrate(-5.0))
	check(val(floored.MinAllowedHashrate()) == -5.0, "the minimum hashrate is not returned as set")
	must(floored.SetTimestampOfLastUpdate(now - 60))
	estimate = val(floored.TryVardiff(0.0, target, 10.0))
	check(estimate != nil && *estimate == 1.0, "the estimate under a minimum hashrate below zero")

	// A last update in the future resets the counter and updates nothing.
	must(vardiff.SetTimestampOfLastUpdate(now + 1000))
	must(vardiff.SetSharesSinceLastUpdate(5))
	check(val(vardiff.TryVardiff(1000.0, target, 10.0)) == nil, "an update with the last one in the future")
	check(
		val(vardiff.SharesSinceLastUpdate()) == 0 && val(vardiff.LastUpdateTimestamp()) < now+1000,
		"a last update in the future did not reset the counter",
	)
	must(vardiff.SetSharesSinceLastUpdate(7))
	must(vardiff.SetTimestampOfLastUpdate(1))
	must(vardiff.ResetCounter())
	check(
		val(vardiff.SharesSinceLastUpdate()) == 0 && val(vardiff.LastUpdateTimestamp()) >= now,
		"the counter was not reset",
	)
	_, err = vardiff.TryVardiff(1000.0, target[:31], 10.0)
	expect(sv2.ErrSv2VardiffErrorInvalidTarget, err, "vardiff on a target of 31 bytes")

	// --- the merkle root of a job a standard channel built ---

	standardAllocator := val(sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 32, 256, 0, testSeed(t)))
	defer standardAllocator.Destroy()
	standardPrefix := val(standardAllocator.AllocateStandard())
	defer standardPrefix.Destroy()
	standard := val(sv2.NewSv2StandardChannelServer(2, "test", standardPrefix, channelsMaxTarget(), 10_000.0, 2, 1.0, "test", nil))
	defer standard.Destroy()
	must(standard.OnNewTemplate(template, outputs))
	must(standard.OnSetNewPrevHash(makeSetNewPrevHash(channelsNtime)))
	standardJob := val(some(standard.GetActiveJob()))
	defer standardJob.Destroy()
	coinbaseTxPrefix := val(standardJob.GetCoinbaseTxPrefix())
	coinbaseTxSuffix := val(standardJob.GetCoinbaseTxSuffix())
	extranonce := val(standardJob.GetExtranoncePrefix())
	merkleRoot := val(standardJob.GetMerkleRoot())
	fromCoinbase := sv2.Sv2MerkleRootFromPath(coinbaseTxPrefix, coinbaseTxSuffix, extranonce, merklePath)
	check(fromCoinbase != nil && bytes.Equal(*fromCoinbase, merkleRoot), "the merkle root from the coinbase is not the job's")
	coinbaseID := sv2.Sv2MerkleRootFromPath(coinbaseTxPrefix, coinbaseTxSuffix, extranonce, noPath)
	check(
		coinbaseID != nil && len(*coinbaseID) == 32 && !bytes.Equal(*coinbaseID, merkleRoot),
		"no coinbase id from an empty path",
	)
	check(
		bytes.Equal(val(sv2.Sv2MerkleRootFromCoinbaseId(*coinbaseID, merklePath)), merkleRoot),
		"the merkle root from the coinbase id is not the job's",
	)
	check(
		bytes.Equal(val(sv2.Sv2MerkleRootFromCoinbaseId(*coinbaseID, noPath)), *coinbaseID),
		"the root of an empty path is not the coinbase id",
	)
	check(
		sv2.Sv2MerkleRootFromPath(coinbaseTxPrefix, coinbaseTxSuffix, extranonce[:31], merklePath) == nil,
		"a merkle root from bytes that are not a transaction",
	)
	_, err = sv2.Sv2MerkleRootFromCoinbaseId((*coinbaseID)[:31], merklePath)
	expect(sv2.ErrSv2MerkleRootErrorInvalidCoinbaseId, err, "merkle root from a coinbase id of 31 bytes")

	// --- the outputs of the template, and of a list ---

	serialized := coinbaseTxOutputsBytes()
	fromTemplate := val(sv2.Sv2DeserializeTemplateOutputs(serialized, 1))
	check(
		len(fromTemplate) == 1 && fromTemplate[0].Value == 0 && bytes.Equal(fromTemplate[0].ScriptPubkey, serialized[9:]),
		"the output of the template",
	)
	check(len(val(sv2.Sv2DeserializeTemplateOutputs([]byte{}, 0))) == 0, "no outputs from a count of zero")
	_, err = sv2.Sv2DeserializeTemplateOutputs(serialized, 2)
	expect(sv2.ErrSv2OutputsDeserializationErrorFailedToDeserializeOutputs, err, "template outputs fewer than their count")
	_, err = sv2.Sv2DeserializeTemplateOutputs(repeatedByte(0xff, 3), 1)
	expect(sv2.ErrSv2OutputsDeserializationErrorFailedToDeserializeOutputs, err, "template outputs from garbage")
	listed := val(sv2.Sv2DeserializeOutputs(append([]byte{0x01}, serialized...)))
	check(
		len(listed) == 1 && listed[0].Value == 0 && bytes.Equal(listed[0].ScriptPubkey, serialized[9:]),
		"the output of a list",
	)
	_, err = sv2.Sv2DeserializeOutputs(serialized)
	expect(sv2.ErrSv2OutputsDeserializationErrorFailedToDeserializeOutputs, err, "a list of outputs without its count")
	_, err = sv2.Sv2DeserializeOutputs(repeatedByte(0xff, 3))
	expect(sv2.ErrSv2OutputsDeserializationErrorFailedToDeserializeOutputs, err, "a list of outputs from garbage")

	// --- the coinbase of a job an extended channel built, with and without BIP141 data ---

	extendedAllocator := val(sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 22, 256, 0, testSeed(t)))
	defer extendedAllocator.Destroy()
	extendedPrefix := val(extendedAllocator.AllocateExtended(20))
	defer extendedPrefix.Destroy()
	maxPastJobs := uint32(4)
	extended := val(sv2.NewSv2ExtendedChannelServer(1, "test", extendedPrefix, channelsMaxTarget(), 10_000.0, true, 20, 2, 1.0, "test", &maxPastJobs))
	defer extended.Destroy()
	must(extended.OnNewTemplate(template, outputs))
	must(extended.OnSetNewPrevHash(makeSetNewPrevHash(channelsNtime)))
	extendedJob := val(some(extended.GetActiveJob()))
	defer extendedJob.Destroy()
	withPrefix := val(extendedJob.GetCoinbaseTxPrefixWithBip141())
	withSuffix := val(extendedJob.GetCoinbaseTxSuffixWithBip141())
	withoutPrefix := val(extendedJob.GetCoinbaseTxPrefixWithoutBip141())
	withoutSuffix := val(extendedJob.GetCoinbaseTxSuffixWithoutBip141())
	stripped := val(sv2.Sv2TryStripBip141(withPrefix, withSuffix))
	check(
		stripped != nil &&
			bytes.Equal(stripped.CoinbaseTxPrefix, withoutPrefix) &&
			bytes.Equal(stripped.CoinbaseTxSuffix, withoutSuffix) &&
			!bytes.Equal(withoutPrefix, withPrefix),
		"the stripped coinbase is not the job's without BIP141 data",
	)
	check(val(sv2.Sv2TryStripBip141(withoutPrefix, withoutSuffix)) == nil, "a coinbase without BIP141 data was stripped")

	marked := []byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x01}
	_, err = sv2.Sv2TryStripBip141([]byte{0x02, 0x00, 0x00}, withSuffix)
	expect(sv2.ErrSv2StripBip141ErrorFailedToDeserializeCoinbaseInputs, err, "coinbase prefix too short for a marker and flag")
	_, err = sv2.Sv2TryStripBip141(marked[:6], withSuffix)
	expect(sv2.ErrSv2StripBip141ErrorFailedToDeserializeCoinbaseInputs, err, "coinbase prefix too short for an input count")
	_, err = sv2.Sv2TryStripBip141([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x02, 0x01}, withSuffix)
	expect(sv2.ErrSv2StripBip141ErrorUnsupportedBip141Flag, err, "coinbase with the flag 2")
	var unsupported *sv2.Sv2StripBip141ErrorUnsupportedBip141Flag
	check(errors.As(err, &unsupported) && unsupported.Flag == 2, "the refusal of a BIP141 flag does not carry the flag")
	_, err = sv2.Sv2TryStripBip141([]byte{0x02, 0x00, 0x00, 0x00, 0x00, 0x01, 0x02}, withSuffix)
	expect(sv2.ErrSv2StripBip141ErrorUnexpectedInputCount, err, "coinbase with two inputs")
	_, err = sv2.Sv2TryStripBip141(marked, repeatedByte(0x00, 3))
	expect(sv2.ErrSv2StripBip141ErrorFailedToDeserializeCoinbaseLockTime, err, "coinbase suffix of 3 bytes")
	_, err = sv2.Sv2TryStripBip141(marked, repeatedByte(0x00, 37))
	expect(sv2.ErrSv2StripBip141ErrorFailedToDeserializeCoinbaseWitness, err, "coinbase suffix of 37 bytes")
	_, err = sv2.Sv2TryStripBip141(marked, repeatedByte(0x00, 38))
	expect(sv2.ErrSv2StripBip141ErrorUnexpectedWitnessFraming, err, "coinbase suffix without a witness of one item")
}
