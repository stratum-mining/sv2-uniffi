"""
Server channel tests for sv2-uniffi.

Prebuilt jobs and their activation, the targets a channel keeps, and what share validation
refuses.
"""

import os
import math
import traceback

SATS_AVAILABLE_IN_TEMPLATE = 5_000_000_000
PREV_HASH = bytes([
    200, 53, 253, 129, 214, 31, 43, 84, 179, 58, 58, 76, 128, 213, 24, 53, 38, 144,
    205, 88, 172, 20, 251, 22, 217, 141, 21, 221, 21, 0, 0, 0,
])
NTIME = 1746839905
NBITS = 503543726
MAX_TARGET = (b"\xff" * 31) + b"\x00"


def _expect(error, call, what, error_code=None, inner=None):
    """`error_code` is the code the error must carry, `inner` the error it must wrap."""
    try:
        call()
    except error as e:
        if error_code is not None and e.error_code != error_code:
            raise Exception(f"{what}: error code {e.error_code}")
        if inner is not None and not isinstance(e.error, inner):
            raise Exception(f"{what}: unexpected reason: {e.error}")
        return
    raise Exception(f"{what}: expected {error.__name__}")


def _template(future):
    from sv2 import NewTemplate

    return NewTemplate(
        template_id=1,
        future_template=future,
        version=536870912,
        coinbase_tx_version=2,
        coinbase_prefix=b"\x00" * 32,
        coinbase_tx_input_sequence=4294967295,
        coinbase_tx_value_remaining=SATS_AVAILABLE_IN_TEMPLATE,
        coinbase_tx_outputs_count=1,
        coinbase_tx_outputs=bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209,
            222, 253, 63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180,
            139, 235, 216, 54, 151, 78, 140, 249,
        ]),
        coinbase_tx_locktime=0,
        merkle_path=[],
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


def test_server_channels():
    """Test the server channel API that follows the stratum crates."""
    try:
        from sv2 import (
            ShareValidationError,
            SubmitSharesExtended,
            Sv2ChainTip,
            Sv2ExtendedChannelServer,
            Sv2ExtranonceAllocator,
            Sv2GroupChannelServer,
            Sv2JobFactoryError,
            Sv2JobOrigin,
            Sv2PrebuiltJob,
            Sv2ServerExtendedChannelError,
            Sv2ServerGroupChannelError,
            Sv2ServerStandardChannelError,
            SubmitSharesStandard,
            Sv2StandardChannelServer,
        )

        extended_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=22, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        standard_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=32, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )

        def extended(max_target=MAX_TARGET, version_rolling_allowed=True, nominal_hashrate=10_000.0):
            return Sv2ExtendedChannelServer(
                channel_id=1,
                user_identity="test",
                extranonce_prefix=extended_allocator.allocate_extended(min_rollable_size=20),
                max_target=max_target,
                nominal_hashrate=nominal_hashrate,
                version_rolling_allowed=version_rolling_allowed,
                rollable_extranonce_size=20,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string="test",
                max_past_jobs=4,
            )

        # a zero max target is refused when the channel is opened, and the prefix it was
        # given stays reserved like the one of a closed channel
        _expect(
            Sv2ServerExtendedChannelError.OpenChannelInvalidMaxTarget,
            lambda: extended(max_target=b"\x00" * 32),
            "zero max_target",
            error_code="max-target-out-of-range",
        )
        if (extended_allocator.allocated_count(), extended_allocator.reserved_count()) != (0, 1):
            raise Exception("the prefix of a refused channel is not reserved")

        for hashrate in (math.nan, math.inf, -1.0):
            _expect(
                Sv2ServerExtendedChannelError.OpenChannelInvalidNominalHashrate,
                lambda: extended(nominal_hashrate=hashrate),
                f"extended channel with a nominal hashrate of {hashrate}",
                error_code="invalid-nominal-hashrate",
            )

        channel = extended()

        # targets
        if channel.get_hashrate_target() != channel.get_target():
            raise Exception("a new channel is not at its hashrate target")
        _expect(
            Sv2ServerExtendedChannelError.InvalidTarget,
            lambda: channel.set_target(b"\xff" * 32),
            "set_target above max_target",
        )
        _expect(
            Sv2ServerExtendedChannelError.InvalidTarget,
            lambda: channel.set_target(b"\x00" * 32),
            "zero set_target",
        )
        _expect(
            Sv2ServerExtendedChannelError.UpdateChannelInvalidMaxTarget,
            lambda: channel.update_channel(10_000.0, b"\x00" * 32),
            "update_channel with a zero max target",
            error_code="max-target-out-of-range",
        )
        for hashrate in (math.nan, math.inf, -1.0):
            _expect(
                Sv2ServerExtendedChannelError.UpdateChannelInvalidNominalHashrate,
                lambda: channel.update_channel(hashrate, None),
                f"update_channel with a nominal hashrate of {hashrate}",
                error_code="invalid-nominal-hashrate",
            )
        hashrate_target = channel.get_hashrate_target()
        if not channel.set_upstream_target(MAX_TARGET):
            raise Exception("an easier upstream target did not change the channel target")
        if channel.get_target() != MAX_TARGET:
            raise Exception("the channel is not at the easier upstream target")
        if channel.get_hashrate_target() != hashrate_target:
            raise Exception("the upstream target changed the hashrate target")
        # an update of the channel moves its hashrate target and keeps the upstream one applied
        nominal_hashrate = channel.get_nominal_hashrate()
        channel.update_channel(nominal_hashrate * 1000.0, None)
        if channel.get_hashrate_target() == hashrate_target or channel.get_target() != MAX_TARGET:
            raise Exception("update_channel did not keep the upstream target applied")
        channel.update_channel(nominal_hashrate, None)
        if channel.get_hashrate_target() != hashrate_target or channel.get_target() != MAX_TARGET:
            raise Exception("update_channel did not return the channel to its hashrate target")
        if not channel.set_upstream_target(None):
            raise Exception("clearing the upstream target did not change the channel target")
        if channel.get_target() != hashrate_target:
            raise Exception("the channel did not return to its hashrate target")

        if channel.get_stable_hashrate():
            raise Exception("a new channel has a stable hashrate")
        channel.set_stable_hashrate(True)
        if not channel.get_stable_hashrate():
            raise Exception("set_stable_hashrate was not applied")

        # a job from a template, activated by its SetNewPrevHash
        channel.on_new_template(_template(future=True), _outputs())
        channel.on_set_new_prev_hash(_prev_hash())
        template_job = channel.get_active_job()
        if not isinstance(template_job.get_job_origin(), Sv2JobOrigin.NEW_TEMPLATE):
            raise Exception("the job of a template has another origin")
        if template_job.get_ntime_start() != NTIME:
            raise Exception("an activated job does not carry the chain tip's ntime_start")
        if channel.get_job_target(template_job.get_job_id()) != channel.get_target():
            raise Exception("the active job is not at the channel target")
        if channel.get_job_target(12345) is not None:
            raise Exception("an unknown job has a target")

        # a prebuilt job carries the bytes of a NewExtendedMiningJob as given
        message = template_job.get_job_message()

        def prebuilt(ntime_start):
            return Sv2PrebuiltJob(
                ntime_start=ntime_start,
                version=message.version,
                coinbase_tx_prefix=message.coinbase_tx_prefix,
                coinbase_tx_suffix=message.coinbase_tx_suffix,
                merkle_path=[],
            )

        _expect(
            Sv2ServerExtendedChannelError.JobNtimeStartBelowChainTip,
            lambda: channel.on_prebuilt_job(prebuilt(NTIME - 1)),
            "prebuilt job below the chain tip",
        )
        _expect(
            Sv2ServerExtendedChannelError.JobFactoryError,
            lambda: channel.on_prebuilt_job(
                Sv2PrebuiltJob(
                    ntime_start=None,
                    version=message.version,
                    coinbase_tx_prefix=b"\x01",
                    coinbase_tx_suffix=b"\x02",
                    merkle_path=[],
                )
            ),
            "prebuilt job that is not a coinbase",
            inner=Sv2JobFactoryError.InvalidPrebuiltCoinbase,
        )
        # a transaction that deserializes but spends an output is not a coinbase either
        null_outpoint = b"\x00" * 32 + b"\xff" * 4
        if message.coinbase_tx_prefix.count(null_outpoint) != 1:
            raise Exception("the coinbase prefix does not hold one null outpoint")
        _expect(
            Sv2ServerExtendedChannelError.JobFactoryError,
            lambda: channel.on_prebuilt_job(
                Sv2PrebuiltJob(
                    ntime_start=None,
                    version=message.version,
                    coinbase_tx_prefix=message.coinbase_tx_prefix.replace(null_outpoint, b"\x01" + null_outpoint[1:]),
                    coinbase_tx_suffix=message.coinbase_tx_suffix,
                    merkle_path=[],
                )
            ),
            "prebuilt job whose transaction spends an output",
            inner=Sv2JobFactoryError.InvalidPrebuiltCoinbase,
        )
        _expect(
            Sv2ServerExtendedChannelError.BadPrebuiltJob,
            lambda: channel.on_prebuilt_job(
                Sv2PrebuiltJob(
                    ntime_start=None,
                    version=message.version,
                    coinbase_tx_prefix=message.coinbase_tx_prefix,
                    coinbase_tx_suffix=message.coinbase_tx_suffix,
                    merkle_path=[b"\x00" * 31],
                )
            ),
            "prebuilt job with a short merkle path hash",
        )

        active_job_id = channel.on_prebuilt_job(prebuilt(NTIME + 1))
        active_job = channel.get_active_job()
        if active_job.get_job_id() != active_job_id:
            raise Exception("a prebuilt job with an ntime_start is not the active job")
        if not isinstance(active_job.get_job_origin(), Sv2JobOrigin.PREBUILT):
            raise Exception("a prebuilt job has another origin")
        if active_job.get_job_message().coinbase_tx_prefix != message.coinbase_tx_prefix:
            raise Exception("a prebuilt job does not carry its bytes as given")
        if channel.get_past_job(template_job.get_job_id()) is None:
            raise Exception("the job a prebuilt job replaced is not a past job")

        future_job_id = channel.on_prebuilt_job(prebuilt(None))
        if not channel.get_future_job(future_job_id).is_future():
            raise Exception("a prebuilt job without an ntime_start is not a future job")
        next_tip = Sv2ChainTip(prev_hash=bytes(reversed(PREV_HASH)), nbits=NBITS, ntime_start=NTIME + 600)
        _expect(
            Sv2ServerExtendedChannelError.JobIdNotFound,
            lambda: channel.activate_future_job(12345, next_tip),
            "activating an unknown job",
        )
        _expect(
            Sv2ServerExtendedChannelError.BadChainTip,
            lambda: channel.activate_future_job(
                future_job_id, Sv2ChainTip(prev_hash=b"\x00", nbits=NBITS, ntime_start=NTIME)
            ),
            "chain tip with a short prev_hash",
        )
        channel.activate_future_job(future_job_id, next_tip)
        if channel.get_active_job().get_job_id() != future_job_id:
            raise Exception("activate_future_job did not activate the job")
        if channel.get_chain_tip().prev_hash != next_tip.prev_hash:
            raise Exception("activate_future_job did not move the chain tip")
        if channel.get_past_job(active_job_id) is not None:
            raise Exception("a past job survived the chain tip change")

        # share validation: what is refused comes with the code for SubmitShares.Error, and
        # is counted
        def share(job_id, ntime, version=message.version):
            return SubmitSharesExtended(
                channel_id=1,
                sequence_number=0,
                job_id=job_id,
                nonce=0,
                ntime=ntime,
                version=version,
                extranonce=b"\x00" * 20,
            )

        def refused(submit, variant, error_code, what):
            try:
                channel.validate_share(submit)
            except Sv2ServerExtendedChannelError.ShareValidationFailed as e:
                if e.error != variant:
                    raise Exception(f"{what}: refused as {e.error}")
                if e.error_code != error_code:
                    raise Exception(f"{what}: error code {e.error_code}")
                return
            raise Exception(f"{what}: share was not refused")

        refused(share(12345, NTIME + 600), ShareValidationError.INVALID_JOB_ID, "invalid-job-id", "unknown job")
        refused(share(active_job_id, NTIME + 600), ShareValidationError.STALE, "stale-share", "job of the previous chain tip")
        refused(share(future_job_id, NTIME + 599), ShareValidationError.INVALID, "invalid-share", "ntime below the job's ntime_start")
        refused(share(future_job_id, NTIME + 600 + 7201), ShareValidationError.INVALID, "invalid-share", "ntime more than 2 hours past the job's ntime_start")
        refused(share(future_job_id, NTIME + 600, message.version ^ 1), ShareValidationError.INVALID, "invalid-non-rollable-version-bit", "version bit outside the BIP323 mask")

        accounting = channel.get_share_accounting()
        if accounting.get_rejected_shares_count() != 5:
            raise Exception(f"{accounting.get_rejected_shares_count()} rejected shares, want 5")
        if accounting.get_rejected_shares_error_count("invalid-share") != 2:
            raise Exception("invalid-share was not counted twice")
        counts = {r.error_code: r.count for r in accounting.get_rejected_shares()}
        if counts != {
            "invalid-job-id": 1,
            "stale-share": 1,
            "invalid-share": 2,
            "invalid-non-rollable-version-bit": 1,
        }:
            raise Exception(f"unexpected rejected shares: {counts}")
        if accounting.is_seen_shares_budget_exhausted():
            raise Exception("the seen shares budget is exhausted without an accepted share")
        if channel.close_partial_share_batch():
            raise Exception("a batch without accepted shares needs no SubmitShares.Success")

        # group channel
        group = Sv2GroupChannelServer(
            group_channel_id=10,
            full_extranonce_size=22,
            version_rolling_allowed=True,
            pool_tag_string="test",
        )
        if not group.is_empty() or group.get_channel_ids_count() != 0:
            raise Exception("a new group channel has channels")
        group.add_channel_id(1, 22)
        if group.is_empty() or group.get_channel_ids_count() != 1 or not group.has_channel_id(1):
            raise Exception("add_channel_id was not applied")
        if group.has_channel_id(2):
            raise Exception("the group has a channel that was not added")
        _expect(
            Sv2ServerGroupChannelError.ChainTipNotSet,
            lambda: group.on_prebuilt_job(prebuilt(NTIME)),
            "active prebuilt job without a chain tip",
        )
        group_job_id = group.on_prebuilt_job(prebuilt(None))
        _expect(
            Sv2ServerGroupChannelError.JobIdNotFound,
            lambda: group.activate_future_job(12345, next_tip),
            "activating an unknown group job",
        )
        group.activate_future_job(group_job_id, next_tip)
        if group.get_active_job().get_job_id() != group_job_id:
            raise Exception("the group's prebuilt job was not activated")
        if group.get_chain_tip().ntime_start != NTIME + 600:
            raise Exception("the group's chain tip was not updated")

        # an extended channel refuses a group job that allows version rolling when it does not
        strict = extended(version_rolling_allowed=False)
        _expect(
            Sv2ServerExtendedChannelError.GroupJobVersionRollingNotAllowed,
            lambda: strict.on_group_channel_job(channel.get_active_job()),
            "group job looser than the channel",
        )

        # the upstream's bytes replace the front of the channel's prefix, which keeps the rest
        local_prefix = strict.get_extranonce_prefix()
        strict.set_upstream_extranonce_prefix(b"\x01\x02")
        if strict.get_extranonce_prefix() != b"\x01\x02" + local_prefix:
            raise Exception("the upstream prefix was not put in front of the channel's")
        if strict.get_full_extranonce_size() != 24:
            raise Exception("the full extranonce did not grow with the upstream prefix")
        _expect(
            Sv2ServerExtendedChannelError.ExtranoncePrefixTooLarge,
            lambda: strict.set_upstream_extranonce_prefix(b"\x00" * 12),
            "upstream prefix that makes the extranonce longer than 32 bytes",
        )
        if strict.get_extranonce_prefix() != b"\x01\x02" + local_prefix:
            raise Exception("a refused upstream prefix changed the channel")

        # standard channel
        def standard_channel(max_target=MAX_TARGET, nominal_hashrate=10_000.0):
            return Sv2StandardChannelServer(
                channel_id=2,
                user_identity="test",
                extranonce_prefix=standard_allocator.allocate_standard(),
                max_target=max_target,
                nominal_hashrate=nominal_hashrate,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string="test",
                max_past_jobs=None,
            )

        _expect(
            Sv2ServerStandardChannelError.OpenChannelInvalidMaxTarget,
            lambda: standard_channel(max_target=b"\x00" * 32),
            "standard channel with a zero max_target",
            error_code="max-target-out-of-range",
        )
        for hashrate in (math.nan, math.inf, -1.0):
            _expect(
                Sv2ServerStandardChannelError.OpenChannelInvalidNominalHashrate,
                lambda: standard_channel(nominal_hashrate=hashrate),
                f"standard channel with a nominal hashrate of {hashrate}",
                error_code="invalid-nominal-hashrate",
            )
        standard = standard_channel()
        _expect(
            Sv2ServerStandardChannelError.InvalidTarget,
            lambda: standard.set_target(b"\xff" * 32),
            "standard set_target above max_target",
        )
        _expect(
            Sv2ServerStandardChannelError.InvalidTarget,
            lambda: standard.set_target(b"\x00" * 32),
            "standard set_target of zero",
        )
        _expect(
            Sv2ServerStandardChannelError.UpdateChannelInvalidMaxTarget,
            lambda: standard.update_channel(10_000.0, b"\x00" * 32),
            "standard update_channel with a zero max target",
            error_code="max-target-out-of-range",
        )
        for hashrate in (math.nan, math.inf, -1.0):
            _expect(
                Sv2ServerStandardChannelError.UpdateChannelInvalidNominalHashrate,
                lambda: standard.update_channel(hashrate, None),
                f"standard update_channel with a nominal hashrate of {hashrate}",
                error_code="invalid-nominal-hashrate",
            )
        # a standard channel's prefix is the whole extranonce, so it has no room for more
        standard_prefix = standard.get_extranonce_prefix()
        _expect(
            Sv2ServerStandardChannelError.ExtranoncePrefixTooLarge,
            lambda: standard.set_upstream_extranonce_prefix(b"\x01"),
            "upstream prefix on a standard channel with a 32 byte extranonce",
        )
        if standard.get_extranonce_prefix() != standard_prefix:
            raise Exception("a refused upstream prefix changed the standard channel")
        standard.on_new_template(_template(future=True), _outputs())
        standard.on_set_new_prev_hash(_prev_hash())
        standard_job = standard.get_active_job()
        if not isinstance(standard_job.get_job_origin(), Sv2JobOrigin.NEW_TEMPLATE):
            raise Exception("the standard job of a template has another origin")
        if standard_job.get_version() != 536870912 or standard_job.get_ntime_start() != NTIME:
            raise Exception("the standard job does not carry its version and ntime_start")
        if not standard_job.get_coinbase_tx_prefix() or not standard_job.get_coinbase_tx_suffix():
            raise Exception("the standard job has no coinbase bytes")
        def standard_refused(ntime, version, error_code, what):
            try:
                standard.validate_share(
                    SubmitSharesStandard(
                        channel_id=2,
                        sequence_number=0,
                        job_id=standard_job.get_job_id(),
                        nonce=0,
                        ntime=ntime,
                        version=version,
                    )
                )
            except Sv2ServerStandardChannelError.ShareValidationFailed as e:
                if (e.error, e.error_code) != (ShareValidationError.INVALID, error_code):
                    raise Exception(f"{what}: refused as {e.error}, {e.error_code}")
                return
            raise Exception(f"{what}: share was not refused")

        standard_refused(NTIME - 1, 536870912, "invalid-share", "standard ntime below the job's ntime_start")
        standard_refused(NTIME + 7201, 536870912, "invalid-share", "standard ntime more than 2 hours past the job's ntime_start")
        standard_refused(NTIME, 536870912 ^ 1, "invalid-non-rollable-version-bit", "standard version bit outside the BIP323 mask")
        if standard.get_share_accounting().get_rejected_shares_count() != 3:
            raise Exception("the standard channel did not count its rejected shares")

        if standard.get_job_target(standard_job.get_job_id()) != standard.get_target():
            raise Exception("the active standard job is not at the channel target")
        if standard.get_hashrate_target() != standard.get_target():
            raise Exception("a new standard channel is not at its hashrate target")
        if standard.set_upstream_target(None) or standard.close_partial_share_batch():
            raise Exception("a standard channel without upstream target or shares changed")
        # an upstream target is kept applied across an update of the channel, as on an
        # extended channel
        standard_hashrate_target = standard.get_hashrate_target()
        if not standard.set_upstream_target(MAX_TARGET) or standard.get_target() != MAX_TARGET:
            raise Exception("the standard channel is not at the easier upstream target")
        standard_hashrate = standard.get_nominal_hashrate()
        standard.update_channel(standard_hashrate * 1000.0, None)
        if standard.get_hashrate_target() == standard_hashrate_target or standard.get_target() != MAX_TARGET:
            raise Exception("standard update_channel did not keep the upstream target applied")
        standard.update_channel(standard_hashrate, None)
        if not standard.set_upstream_target(None) or standard.get_target() != standard_hashrate_target:
            raise Exception("the standard channel did not return to its hashrate target")
        standard.set_stable_hashrate(True)
        if not standard.get_stable_hashrate():
            raise Exception("set_stable_hashrate was not applied to the standard channel")
        # the bytes of a prebuilt job leave room for the channel's full extranonce, which is 32
        # bytes on this channel
        group_32 = Sv2GroupChannelServer(
            group_channel_id=11,
            full_extranonce_size=32,
            version_rolling_allowed=True,
            pool_tag_string="test",
        )
        group_32.on_new_template(_template(future=True), _outputs())
        message_32 = group_32.get_future_job(
            group_32.get_future_job_id_from_template_id(1)
        ).get_job_message()
        standard_job_id = standard.on_prebuilt_job(
            Sv2PrebuiltJob(
                ntime_start=None,
                version=message_32.version,
                coinbase_tx_prefix=message_32.coinbase_tx_prefix,
                coinbase_tx_suffix=message_32.coinbase_tx_suffix,
                merkle_path=[],
            )
        )
        standard.activate_future_job(standard_job_id, next_tip)
        if not isinstance(standard.get_active_job().get_job_origin(), Sv2JobOrigin.PREBUILT):
            raise Exception("the standard channel's prebuilt job has another origin")

        print("✓ Server channels test passed")
        return True

    except Exception as e:
        print(f"✗ Server channels test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_server_channels()
    exit(0 if success else 1)
