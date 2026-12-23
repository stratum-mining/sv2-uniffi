"""
Channel utility tests for sv2-uniffi.

The variable difficulty state, the conversions between a hashrate and a target, the merkle
root computations, the deserialization of outputs and the stripping of BIP141 data.
"""

import os
import traceback

SATS_AVAILABLE_IN_TEMPLATE = 5_000_000_000
PREV_HASH = bytes([
    200, 53, 253, 129, 214, 31, 43, 84, 179, 58, 58, 76, 128, 213, 24, 53, 38, 144,
    205, 88, 172, 20, 251, 22, 217, 141, 21, 221, 21, 0, 0, 0,
])
NTIME = 1746839905
NBITS = 503543726
MAX_TARGET = (b"\xff" * 31) + b"\x00"
MERKLE_PATH = [b"\x11" * 32, b"\x22" * 32]
TEMPLATE_OUTPUTS = bytes([
    0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209,
    222, 253, 63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180,
    139, 235, 216, 54, 151, 78, 140, 249,
])
# (2^256 - 1 - 6000) / 6001, the target of 1000 H/s at 10 shares per minute, little-endian
TARGET_1000_HS_10_SPM = bytes.fromhex(
    "354451ff0f99bceb0a006f364451ff0f99bceb0a006f364451ff0f99bceb0a00"
)


def _expect(error, call, what):
    try:
        call()
    except error as e:
        return e
    raise Exception(f"{what}: expected {error.__name__}")


def _check(condition, what):
    if not condition:
        raise Exception(what)


def _template():
    from sv2 import NewTemplate

    return NewTemplate(
        template_id=1,
        future_template=True,
        version=536870912,
        coinbase_tx_version=2,
        coinbase_prefix=b"\x00" * 32,
        coinbase_tx_input_sequence=4294967295,
        coinbase_tx_value_remaining=SATS_AVAILABLE_IN_TEMPLATE,
        coinbase_tx_outputs_count=1,
        coinbase_tx_outputs=TEMPLATE_OUTPUTS,
        coinbase_tx_locktime=0,
        merkle_path=list(MERKLE_PATH),
    )


def _outputs():
    from sv2 import TxOutput

    script = bytes([0, 20, 235, 225, 183, 220, 194, 147, 204, 170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252])
    return [TxOutput(value=SATS_AVAILABLE_IN_TEMPLATE, script_pubkey=script)]


def _prev_hash():
    from sv2 import SetNewPrevHashTemplateDistribution

    return SetNewPrevHashTemplateDistribution(
        template_id=1,
        prev_hash=PREV_HASH,
        ntime_start=NTIME,
        nbits=NBITS,
        target=bytes([0] * 27 + [174, 119, 3, 0, 0]),
    )


def test_channel_utilities():
    """Test the utilities `channels_sv2` has next to its channels."""
    try:
        from sv2 import (
            Sv2ExtendedChannelServer,
            Sv2ExtranonceAllocator,
            Sv2HashRateToTargetError,
            Sv2InputError,
            Sv2MerkleRootError,
            Sv2OutputsDeserializationError,
            Sv2StandardChannelServer,
            Sv2StripBip141Error,
            Sv2VardiffError,
            Sv2VardiffState,
            sv2_deserialize_outputs,
            sv2_deserialize_template_outputs,
            sv2_hash_rate_from_target,
            sv2_hash_rate_to_target,
            sv2_merkle_root_from_coinbase_id,
            sv2_merkle_root_from_path,
            sv2_try_strip_bip141,
        )

        # --- the conversions between a hashrate and a target ---

        target = sv2_hash_rate_to_target(1000.0, 10.0)
        _check(target == TARGET_1000_HS_10_SPM, "the target of 1000 H/s at 10 shares per minute")
        _check(sv2_hash_rate_from_target(target, 10.0) == 1000.0, "the hashrate of that target at 10 shares per minute")
        _expect(
            Sv2HashRateToTargetError.NonFiniteInput,
            lambda: sv2_hash_rate_to_target(float("nan"), 10.0),
            "target of a hashrate that is not a number",
        )
        _expect(
            Sv2HashRateToTargetError.NonFiniteInput,
            lambda: sv2_hash_rate_to_target(1000.0, float("inf")),
            "target at an infinite share rate",
        )
        _expect(
            Sv2HashRateToTargetError.DivisionByZero,
            lambda: sv2_hash_rate_to_target(1000.0, 0.0),
            "target at a share rate of zero",
        )
        _expect(
            Sv2HashRateToTargetError.NegativeInput,
            lambda: sv2_hash_rate_to_target(-1.0, 10.0),
            "target of a negative hashrate",
        )
        _expect(
            Sv2HashRateToTargetError.NegativeInput,
            lambda: sv2_hash_rate_to_target(1000.0, -1.0),
            "target at a negative share rate",
        )
        _expect(
            Sv2InputError.InvalidTarget,
            lambda: sv2_hash_rate_from_target(target[:31], 10.0),
            "hashrate of a target of 31 bytes",
        )
        _expect(
            Sv2InputError.DivisionByZero,
            lambda: sv2_hash_rate_from_target(target, 0.0),
            "hashrate at a share rate of zero",
        )
        _expect(
            Sv2InputError.DivisionByZero,
            lambda: sv2_hash_rate_from_target(target, 6001.0),
            "hashrate at a share rate past 6000",
        )
        _expect(
            Sv2InputError.NegativeInput,
            lambda: sv2_hash_rate_from_target(target, -1.0),
            "hashrate at a negative share rate",
        )
        _expect(
            Sv2InputError.ArithmeticOverflow,
            lambda: sv2_hash_rate_from_target(b"\x00" * 32, 10.0),
            "hashrate of a zero target",
        )
        _expect(
            Sv2InputError.ArithmeticOverflow,
            lambda: sv2_hash_rate_from_target(b"\xff" * 32, 10.0),
            "hashrate of the highest target",
        )
        # a target of 1 at 60 shares per minute is a hashrate of 2^255, past what fits
        _expect(
            Sv2InputError.ArithmeticOverflow,
            lambda: sv2_hash_rate_from_target(b"\x01" + b"\x00" * 31, 60.0),
            "hashrate past 128 bits",
        )

        # --- the variable difficulty state ---

        vardiff = Sv2VardiffState()
        now = vardiff.last_update_timestamp()
        _check(now > NTIME, "a new state does not carry the current time")
        _check(vardiff.shares_since_last_update() == 0, "a new state has shares counted")
        _check(vardiff.min_allowed_hashrate() == 1.0, "the default minimum hashrate is not 1 H/s")
        _check(Sv2VardiffState.new_with_min(5.0).min_allowed_hashrate() == 5.0, "the minimum hashrate given is not kept")
        _check(
            Sv2VardiffState.new_with_min(-1.0).min_allowed_hashrate() == 1.0,
            "a negative minimum hashrate does not fall back to the default",
        )
        vardiff.set_shares_since_last_update(10)
        vardiff.increment_shares_since_last_update()
        _check(vardiff.shares_since_last_update() == 11, "the shares set and the one added are not counted")
        _check(vardiff.try_vardiff(1000.0, target, 10.0) is None, "an update within 15 seconds of the last one")

        # 600 shares in a minute where 10 were expected: the estimate is capped at three times
        # the hashrate, and the counter is reset
        vardiff.set_timestamp_of_last_update(now - 60)
        _check(vardiff.last_update_timestamp() == now - 60, "the timestamp set is not kept")
        vardiff.set_shares_since_last_update(600)
        _check(vardiff.try_vardiff(1000.0, target, 10.0) == 3000.0, "the estimate of a channel far above its share rate")
        _check(vardiff.shares_since_last_update() == 0, "an update did not reset the shares")
        _check(vardiff.last_update_timestamp() >= now, "an update did not reset the timestamp")

        # no share in a minute: a third of the hashrate, and not less than the minimum
        vardiff.set_timestamp_of_last_update(now - 60)
        _check(vardiff.try_vardiff(300.0, target, 10.0) == 100.0, "the estimate of a channel without shares")
        vardiff.set_min_allowed_hashrate(200.0)
        _check(vardiff.min_allowed_hashrate() == 200.0, "the minimum hashrate set is not kept")
        vardiff.set_timestamp_of_last_update(now - 60)
        _check(vardiff.try_vardiff(300.0, target, 10.0) == 200.0, "an estimate below the minimum hashrate")

        # A hashrate that is not finite, or not above the minimum, is taken as the minimum,
        # and so is a minimum set to a value that is not above zero.
        for unusable in (float("inf"), float("nan"), 0.0):
            floored = Sv2VardiffState()
            floored.set_timestamp_of_last_update(now - 60)
            _check(floored.try_vardiff(unusable, target, 10.0) == 1.0, "the estimate from an unusable hashrate")
        floored = Sv2VardiffState()
        floored.set_min_allowed_hashrate(-5.0)
        _check(floored.min_allowed_hashrate() == -5.0, "the minimum hashrate is not returned as set")
        floored.set_timestamp_of_last_update(now - 60)
        _check(floored.try_vardiff(0.0, target, 10.0) == 1.0, "the estimate under a minimum hashrate below zero")

        # a last update in the future resets the counter and updates nothing
        vardiff.set_timestamp_of_last_update(now + 1000)
        vardiff.set_shares_since_last_update(5)
        _check(vardiff.try_vardiff(1000.0, target, 10.0) is None, "an update with the last one in the future")
        _check(
            vardiff.shares_since_last_update() == 0 and vardiff.last_update_timestamp() < now + 1000,
            "a last update in the future did not reset the counter",
        )
        vardiff.set_shares_since_last_update(7)
        vardiff.set_timestamp_of_last_update(1)
        vardiff.reset_counter()
        _check(
            vardiff.shares_since_last_update() == 0 and vardiff.last_update_timestamp() >= now,
            "the counter was not reset",
        )
        _expect(
            Sv2VardiffError.InvalidTarget,
            lambda: vardiff.try_vardiff(1000.0, target[:31], 10.0),
            "vardiff on a target of 31 bytes",
        )

        # --- the merkle root of a job a standard channel built ---

        standard_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=32, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        standard = Sv2StandardChannelServer(
            channel_id=2,
            user_identity="test",
            extranonce_prefix=standard_allocator.allocate_standard(),
            max_target=MAX_TARGET,
            nominal_hashrate=10_000.0,
            share_batch_size=2,
            expected_share_per_minute=1.0,
            pool_tag_string="test",
            max_past_jobs=None,
        )
        standard.on_new_template(_template(), _outputs())
        standard.on_set_new_prev_hash(_prev_hash())
        standard_job = standard.get_active_job()
        coinbase_tx_prefix = standard_job.get_coinbase_tx_prefix()
        coinbase_tx_suffix = standard_job.get_coinbase_tx_suffix()
        extranonce = standard_job.get_extranonce_prefix()
        merkle_root = standard_job.get_merkle_root()
        _check(
            sv2_merkle_root_from_path(coinbase_tx_prefix, coinbase_tx_suffix, extranonce, MERKLE_PATH) == merkle_root,
            "the merkle root from the coinbase is not the job's",
        )
        coinbase_id = sv2_merkle_root_from_path(coinbase_tx_prefix, coinbase_tx_suffix, extranonce, [])
        _check(
            coinbase_id is not None and len(coinbase_id) == 32 and coinbase_id != merkle_root,
            "no coinbase id from an empty path",
        )
        _check(
            sv2_merkle_root_from_coinbase_id(coinbase_id, MERKLE_PATH) == merkle_root,
            "the merkle root from the coinbase id is not the job's",
        )
        _check(sv2_merkle_root_from_coinbase_id(coinbase_id, []) == coinbase_id, "the root of an empty path is not the coinbase id")
        _check(
            sv2_merkle_root_from_path(coinbase_tx_prefix, coinbase_tx_suffix, extranonce[:31], MERKLE_PATH) is None,
            "a merkle root from bytes that are not a transaction",
        )
        _expect(
            Sv2MerkleRootError.InvalidCoinbaseId,
            lambda: sv2_merkle_root_from_coinbase_id(coinbase_id[:31], MERKLE_PATH),
            "merkle root from a coinbase id of 31 bytes",
        )

        # --- the outputs of the template, and of a list ---

        template_outputs = sv2_deserialize_template_outputs(TEMPLATE_OUTPUTS, 1)
        _check(
            len(template_outputs) == 1
            and template_outputs[0].value == 0
            and template_outputs[0].script_pubkey == TEMPLATE_OUTPUTS[9:],
            "the output of the template",
        )
        _check(sv2_deserialize_template_outputs(b"", 0) == [], "no outputs from a count of zero")
        _expect(
            Sv2OutputsDeserializationError.FailedToDeserializeOutputs,
            lambda: sv2_deserialize_template_outputs(TEMPLATE_OUTPUTS, 2),
            "template outputs fewer than their count",
        )
        _expect(
            Sv2OutputsDeserializationError.FailedToDeserializeOutputs,
            lambda: sv2_deserialize_template_outputs(b"\xff" * 3, 1),
            "template outputs from garbage",
        )
        listed_outputs = sv2_deserialize_outputs(b"\x01" + TEMPLATE_OUTPUTS)
        _check(
            len(listed_outputs) == 1
            and listed_outputs[0].value == 0
            and listed_outputs[0].script_pubkey == TEMPLATE_OUTPUTS[9:],
            "the output of a list",
        )
        _expect(
            Sv2OutputsDeserializationError.FailedToDeserializeOutputs,
            lambda: sv2_deserialize_outputs(TEMPLATE_OUTPUTS),
            "a list of outputs without its count",
        )
        _expect(
            Sv2OutputsDeserializationError.FailedToDeserializeOutputs,
            lambda: sv2_deserialize_outputs(b"\xff" * 3),
            "a list of outputs from garbage",
        )

        # --- the coinbase of a job an extended channel built, with and without BIP141 data ---

        extended_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=22, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        extended = Sv2ExtendedChannelServer(
            channel_id=1,
            user_identity="test",
            extranonce_prefix=extended_allocator.allocate_extended(min_rollable_size=20),
            max_target=MAX_TARGET,
            nominal_hashrate=10_000.0,
            version_rolling_allowed=True,
            rollable_extranonce_size=20,
            share_batch_size=2,
            expected_share_per_minute=1.0,
            pool_tag_string="test",
            max_past_jobs=4,
        )
        extended.on_new_template(_template(), _outputs())
        extended.on_set_new_prev_hash(_prev_hash())
        extended_job = extended.get_active_job()
        with_prefix = extended_job.get_coinbase_tx_prefix_with_bip141()
        with_suffix = extended_job.get_coinbase_tx_suffix_with_bip141()
        without_prefix = extended_job.get_coinbase_tx_prefix_without_bip141()
        without_suffix = extended_job.get_coinbase_tx_suffix_without_bip141()
        stripped = sv2_try_strip_bip141(with_prefix, with_suffix)
        _check(
            stripped is not None
            and stripped.coinbase_tx_prefix == without_prefix
            and stripped.coinbase_tx_suffix == without_suffix
            and without_prefix != with_prefix,
            "the stripped coinbase is not the job's without BIP141 data",
        )
        _check(sv2_try_strip_bip141(without_prefix, without_suffix) is None, "a coinbase without BIP141 data was stripped")

        marked = b"\x02\x00\x00\x00\x00\x01\x01"
        _expect(
            Sv2StripBip141Error.FailedToDeserializeCoinbaseInputs,
            lambda: sv2_try_strip_bip141(b"\x02\x00\x00", with_suffix),
            "coinbase prefix too short for a marker and flag",
        )
        _expect(
            Sv2StripBip141Error.FailedToDeserializeCoinbaseInputs,
            lambda: sv2_try_strip_bip141(marked[:6], with_suffix),
            "coinbase prefix too short for an input count",
        )
        unsupported = _expect(
            Sv2StripBip141Error.UnsupportedBip141Flag,
            lambda: sv2_try_strip_bip141(b"\x02\x00\x00\x00\x00\x02\x01", with_suffix),
            "coinbase with the flag 2",
        )
        _check(unsupported.flag == 2, "the refusal of a BIP141 flag does not carry the flag")
        _expect(
            Sv2StripBip141Error.UnexpectedInputCount,
            lambda: sv2_try_strip_bip141(b"\x02\x00\x00\x00\x00\x01\x02", with_suffix),
            "coinbase with two inputs",
        )
        _expect(
            Sv2StripBip141Error.FailedToDeserializeCoinbaseLockTime,
            lambda: sv2_try_strip_bip141(marked, b"\x00" * 3),
            "coinbase suffix of 3 bytes",
        )
        _expect(
            Sv2StripBip141Error.FailedToDeserializeCoinbaseWitness,
            lambda: sv2_try_strip_bip141(marked, b"\x00" * 37),
            "coinbase suffix of 37 bytes",
        )
        _expect(
            Sv2StripBip141Error.UnexpectedWitnessFraming,
            lambda: sv2_try_strip_bip141(marked, b"\x00" * 38),
            "coinbase suffix without a witness of one item",
        )

        print("✓ Channel utilities test passed")
        return True
    except Exception as e:
        print(f"✗ Channel utilities test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_channel_utilities()
    exit(0 if success else 1)
