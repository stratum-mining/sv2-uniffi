"""
Job factory tests for sv2-uniffi.

The job factory, the jobs it builds and the jobs built from their parts, what a channel takes of
them, and the two kinds of extranonce prefix.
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
TAG = b"Sv2/pool/miner/"


def _expect(error, call, what):
    try:
        call()
    except error:
        return
    raise Exception(f"{what}: expected {error.__name__}")


def _check(condition, what):
    if not condition:
        raise Exception(what)


def _template(future, outputs_count=1, merkle_path=()):
    from sv2 import NewTemplate

    return NewTemplate(
        template_id=1,
        future_template=future,
        version=536870912,
        coinbase_tx_version=2,
        coinbase_prefix=b"\x00" * 32,
        coinbase_tx_input_sequence=4294967295,
        coinbase_tx_value_remaining=SATS_AVAILABLE_IN_TEMPLATE,
        coinbase_tx_outputs_count=outputs_count,
        coinbase_tx_outputs=bytes([
            0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209,
            222, 253, 63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180,
            139, 235, 216, 54, 151, 78, 140, 249,
        ]),
        coinbase_tx_locktime=0,
        merkle_path=list(merkle_path),
    )


def _outputs():
    from sv2 import TxOutput

    script = bytes([0, 20, 235, 225, 183, 220, 194, 147, 204, 170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252])
    return [TxOutput(value=SATS_AVAILABLE_IN_TEMPLATE, script_pubkey=script)]


def _long_outputs():
    """One output too long for a field of 64 KiB."""
    from sv2 import TxOutput

    return [TxOutput(value=SATS_AVAILABLE_IN_TEMPLATE, script_pubkey=b"\x00" * 70_000)]


def _tip(prev_hash=PREV_HASH):
    from sv2 import Sv2ChainTip

    return Sv2ChainTip(prev_hash=prev_hash, nbits=NBITS, ntime_start=NTIME)


def _prebuilt(message, coinbase_tx_prefix=None, merkle_path=()):
    from sv2 import Sv2PrebuiltJob

    return Sv2PrebuiltJob(
        ntime_start=None,
        version=message.version,
        coinbase_tx_prefix=message.coinbase_tx_prefix if coinbase_tx_prefix is None else coinbase_tx_prefix,
        coinbase_tx_suffix=message.coinbase_tx_suffix,
        merkle_path=list(merkle_path),
    )


def test_job_factory():
    """Test the job factory, the job constructors and the extranonce prefix conversion."""
    try:
        from sv2 import (
            Sv2ExtendedChannelClient,
            Sv2ExtendedChannelServer,
            Sv2ExtendedJob,
            Sv2ExtendedJobError,
            Sv2ExtranonceAllocator,
            Sv2ExtranonceAllocatorError,
            Sv2ExtranoncePrefix,
            Sv2JobFactory,
            Sv2JobFactoryError,
            Sv2JobOrigin,
            Sv2ServerExtendedChannelError,
            Sv2StandardChannelServer,
            Sv2StandardJob,
            Sv2StandardJobError,
        )

        # the tag of the factory and the scriptSig it makes
        factory = Sv2JobFactory(version_rolling_allowed=True, pool_tag_string="pool", miner_tag_string="miner")
        _check(factory.op_pushbytes_pool_miner_tag() == bytes([len(TAG)]) + TAG, "tag push")
        _check(factory.pool_miner_tag_size() == 16, "tag size")
        _check(factory.script_sig_size(8, 32) == 57, "scriptSig size")
        _check(factory.fits_script_sig_budget(32), "a scriptSig within the budget does not fit")
        _check(not factory.fits_script_sig_budget(76), "a scriptSig past the budget fits")
        _check(factory.script_sig_size(8, 2**63) == 2**63 + 25, "scriptSig size of a huge extranonce")
        _check(factory.script_sig_size(2**62, 2**62) == 2**63 + 17, "scriptSig size of two huge sizes")
        _check(not factory.fits_script_sig_budget(2**63), "a scriptSig of a huge extranonce fits")
        untagged = Sv2JobFactory(version_rolling_allowed=False, pool_tag_string=None, miner_tag_string=None)
        _check(untagged.op_pushbytes_pool_miner_tag() == b"\x06Sv2///", "tag push without tags")
        long_tagged = Sv2JobFactory(version_rolling_allowed=True, pool_tag_string="p" * 80, miner_tag_string=None)
        _expect(
            Sv2JobFactoryError.CoinbaseTxPrefixError,
            long_tagged.op_pushbytes_pool_miner_tag,
            "tag longer than one push",
        )

        # a standard job, from a future template and under a chain tip
        standard_prefix = b"\x11" * 32
        standard_job = factory.new_standard_job(1, None, standard_prefix, _template(True), _outputs())
        _check(standard_job.get_job_id() == 1, "the first job of a factory does not have the id 1")
        _check(standard_job.is_future(), "the job of a future template is not a future job")
        _check(
            isinstance(standard_job.get_job_origin(), Sv2JobOrigin.NEW_TEMPLATE),
            "the standard job of a template has another origin",
        )
        _check(standard_job.get_extranonce_prefix() == standard_prefix, "standard job extranonce prefix")
        _check(len(standard_job.get_coinbase_outputs()) == 2, "standard job coinbase outputs")
        standard_job.activate(NTIME)
        _check(
            not standard_job.is_future()
            and standard_job.get_ntime_start() == NTIME
            and standard_job.get_job_message().ntime_start == NTIME,
            "the standard job was not activated",
        )
        tipped_standard_job = factory.new_standard_job(1, _tip(), standard_prefix, _template(False), _outputs())
        _check(tipped_standard_job.get_ntime_start() == NTIME, "a standard job does not carry the chain tip's ntime_start")
        _check(tipped_standard_job.get_job_id() == 2, "job ids are not sequential")

        # what the factory refuses
        _expect(
            Sv2JobFactoryError.ChainTipRequired,
            lambda: factory.new_standard_job(1, None, standard_prefix, _template(False), _outputs()),
            "template that is not a future one without a chain tip",
        )
        _expect(
            Sv2JobFactoryError.BadChainTip,
            lambda: factory.new_standard_job(1, _tip(PREV_HASH[:31]), standard_prefix, _template(False), _outputs()),
            "chain tip with a short prev_hash",
        )
        _expect(
            Sv2JobFactoryError.InvalidCoinbaseOutputsSum,
            lambda: factory.new_standard_job(1, _tip(), standard_prefix, _template(False), []),
            "outputs that do not add up",
        )
        _expect(
            Sv2JobFactoryError.ScriptSigSizeTooLarge,
            lambda: factory.new_standard_job(1, _tip(), b"\x11" * 60, _template(False), _outputs()),
            "extranonce past the scriptSig budget",
        )
        _expect(
            Sv2JobFactoryError.DeserializeCoinbaseOutputsError,
            lambda: factory.new_standard_job(1, _tip(), standard_prefix, _template(False, outputs_count=2), _outputs()),
            "template with fewer outputs than it counts",
        )
        _expect(
            Sv2JobFactoryError.FailedToConvertMessage,
            lambda: factory.new_standard_job(
                1, _tip(), standard_prefix, _template(False, merkle_path=[b"\x00" * 31]), _outputs()
            ),
            "template with a short merkle path hash",
        )

        # an extended job, whose prefix is replaced, and a future one that is activated
        extended_prefix = b"\x01\x02"
        extended_job = factory.new_extended_job(1, _tip(), extended_prefix, _template(False), _outputs(), 22)
        _check(
            isinstance(extended_job.get_job_origin(), Sv2JobOrigin.NEW_TEMPLATE),
            "the extended job of a template has another origin",
        )
        _check(extended_job.version_rolling_allowed(), "the extended job does not follow the factory on version rolling")
        _check(extended_job.get_ntime_start() == NTIME, "an extended job does not carry the chain tip's ntime_start")
        _check(TAG in extended_job.get_job_message().coinbase_tx_prefix, "the coinbase does not carry the tag")
        _check(extended_job.get_extranonce_prefix() == extended_prefix, "extended job extranonce prefix")
        extended_job.set_extranonce_prefix(b"\xaa\xbb\xcc")
        _check(extended_job.get_extranonce_prefix() == b"\xaa\xbb\xcc", "the extranonce prefix was not replaced")
        future_job = factory.new_extended_job(1, None, extended_prefix, _template(True), _outputs(), 22)
        _check(future_job.is_future(), "the extended job of a future template is not a future job")
        future_job.activate(NTIME + 1)
        _check(
            not future_job.is_future()
            and future_job.get_ntime_start() == NTIME + 1
            and future_job.get_job_message().ntime_start == NTIME + 1,
            "the extended job was not activated",
        )
        _expect(
            Sv2JobFactoryError.ScriptSigSizeTooLarge,
            lambda: factory.new_extended_job(1, _tip(), extended_prefix, _template(False), _outputs(), 60),
            "full extranonce past the scriptSig budget",
        )
        _expect(
            Sv2JobFactoryError.CoinbaseTxSuffixError,
            lambda: factory.new_extended_job(1, _tip(), extended_prefix, _template(False), _long_outputs(), 22),
            "coinbase too long for the job message",
        )

        # the coinbase of a template, for a DeclareMiningJob
        coinbase = factory.new_coinbase_tx_prefix_and_suffix(_template(False), _outputs(), 22)
        _check(
            coinbase.coinbase_tx_prefix == extended_job.get_coinbase_tx_prefix_with_bip141()
            and coinbase.coinbase_tx_suffix == extended_job.get_coinbase_tx_suffix_with_bip141(),
            "the coinbase prefix and suffix are not those of the job of the same template",
        )
        _expect(
            Sv2JobFactoryError.InvalidCoinbaseOutputsSum,
            lambda: factory.new_coinbase_tx_prefix_and_suffix(_template(False), [], 22),
            "coinbase with outputs that do not add up",
        )

        # a SetCustomMiningJob from a template, and the job a pool builds from it
        custom = factory.new_custom_job(1, 7, b"\x01\x02", _tip(), _template(False), _outputs(), 22)
        _check(
            custom.channel_id == 1
            and custom.request_id == 7
            and custom.mining_job_token == b"\x01\x02"
            and custom.prev_hash == PREV_HASH
            and custom.ntime_start == NTIME
            and custom.nbits == NBITS,
            "the custom job does not carry what it was given",
        )
        _check(
            custom.coinbase_prefix == b"\x00" * 32 + bytes([len(TAG)]) + TAG + bytes([22]),
            "the coinbase prefix of the custom job is not the template's, the tag and the extranonce push",
        )
        _expect(
            Sv2JobFactoryError.BadToken,
            lambda: factory.new_custom_job(1, 7, b"\x00" * 256, _tip(), _template(False), _outputs(), 22),
            "token longer than 255 bytes",
        )
        _expect(
            Sv2JobFactoryError.BadChainTip,
            lambda: factory.new_custom_job(1, 7, b"", _tip(PREV_HASH[:31]), _template(False), _outputs(), 22),
            "custom job under a chain tip with a short prev_hash",
        )
        _expect(
            Sv2JobFactoryError.ScriptSigSizeTooLarge,
            lambda: factory.new_custom_job(1, 7, b"", _tip(), _template(False), _outputs(), 60),
            "custom job with a full extranonce past the scriptSig budget",
        )
        _expect(
            Sv2JobFactoryError.InvalidCoinbaseOutputsSum,
            lambda: factory.new_custom_job(1, 7, b"", _tip(), _template(False), [], 22),
            "custom job with outputs that do not add up",
        )
        _expect(
            Sv2JobFactoryError.FailedToSerializeCoinbaseOutputs,
            lambda: factory.new_custom_job(1, 7, b"", _tip(), _template(False), _long_outputs(), 22),
            "custom job with outputs too long for the message",
        )
        custom_job = untagged.new_extended_job_from_custom_job(custom, extended_prefix, 22)
        _check(
            isinstance(custom_job.get_job_origin(), Sv2JobOrigin.SET_CUSTOM_MINING_JOB),
            "the job of a custom job has another origin",
        )
        _check(
            not custom_job.is_future() and custom_job.get_ntime_start() == NTIME,
            "the job of a custom job does not carry its ntime_start",
        )
        _check(not custom_job.version_rolling_allowed(), "the job of a custom job does not follow the factory on version rolling")
        _check(len(custom_job.get_coinbase_outputs()) == 2, "custom job coinbase outputs")
        _expect(
            Sv2JobFactoryError.ScriptSigSizeTooLarge,
            lambda: untagged.new_extended_job_from_custom_job(custom, extended_prefix, 60),
            "custom job whose coinbase prefix and extranonce pass the scriptSig budget",
        )
        custom.coinbase_tx_outputs = b"\xff"
        _expect(
            Sv2JobFactoryError.DeserializeCoinbaseOutputsError,
            lambda: untagged.new_extended_job_from_custom_job(custom, extended_prefix, 22),
            "custom job whose outputs are not outputs",
        )
        custom.prev_hash = PREV_HASH[:31]
        _expect(
            Sv2JobFactoryError.FailedToConvertMessage,
            lambda: untagged.new_extended_job_from_custom_job(custom, extended_prefix, 22),
            "custom job with a short prev_hash",
        )
        custom = factory.new_custom_job(1, 7, b"\x01\x02", _tip(), _template(False), _outputs(), 22)

        # a job from prebuilt bytes
        message = extended_job.get_job_message()
        prebuilt_job = factory.new_extended_job_from_prebuilt_job(1, extended_prefix, _prebuilt(message), 22)
        _check(
            isinstance(prebuilt_job.get_job_origin(), Sv2JobOrigin.PREBUILT),
            "the job of a prebuilt job has another origin",
        )
        _check(prebuilt_job.is_future(), "a prebuilt job without an ntime_start is not a future job")
        _check(len(prebuilt_job.get_coinbase_outputs()) == 0, "a prebuilt job has coinbase outputs")
        _check(
            prebuilt_job.get_coinbase_tx_prefix_with_bip141() == message.coinbase_tx_prefix,
            "the bytes of a prebuilt job were not kept as given",
        )
        # a size no allocation can have is refused, where the crate would allocate it
        _expect(
            Sv2JobFactoryError.ScriptSigSizeTooLarge,
            lambda: factory.new_extended_job_from_prebuilt_job(1, extended_prefix, _prebuilt(message), 2**63),
            "prebuilt job with a full extranonce size no allocation has",
        )
        _expect(
            Sv2JobFactoryError.InvalidPrebuiltCoinbase,
            lambda: factory.new_extended_job_from_prebuilt_job(
                1, extended_prefix, _prebuilt(message, coinbase_tx_prefix=b"\x00"), 22
            ),
            "prebuilt bytes that are not a coinbase",
        )
        _expect(
            Sv2JobFactoryError.BadPrebuiltJob,
            lambda: factory.new_extended_job_from_prebuilt_job(
                1, extended_prefix, _prebuilt(message, merkle_path=[b"\x00" * 31]), 22
            ),
            "prebuilt job with a short merkle path hash",
        )

        # jobs built from their parts
        from_template = Sv2ExtendedJob.from_template(
            _template(False), extended_prefix, _outputs(),
            extended_job.get_coinbase_tx_prefix_with_bip141(), extended_job.get_coinbase_tx_suffix_with_bip141(), message,
        )
        _check(
            from_template.get_job_id() == extended_job.get_job_id()
            and len(from_template.get_coinbase_outputs()) == 2
            and from_template.get_extranonce_prefix() == extended_prefix
            and from_template.get_coinbase_tx_prefix_with_bip141() == extended_job.get_coinbase_tx_prefix_with_bip141()
            and isinstance(from_template.get_job_origin(), Sv2JobOrigin.NEW_TEMPLATE),
            "an extended job built from its parts does not carry them",
        )
        _expect(
            Sv2ExtendedJobError.FailedToDeserializeCoinbaseOutputs,
            lambda: Sv2ExtendedJob.from_template(_template(False, outputs_count=2), extended_prefix, _outputs(), b"", b"", message),
            "extended job from a template with fewer outputs than it counts",
        )
        _expect(
            Sv2ExtendedJobError.FailedToConvertMessage,
            lambda: Sv2ExtendedJob.from_template(
                _template(False, merkle_path=[b"\x00" * 31]), extended_prefix, _outputs(), b"", b"", message
            ),
            "extended job from a template with a short merkle path hash",
        )
        from_custom = Sv2ExtendedJob.from_custom_job(
            custom, extended_prefix, _outputs(), b"\x01", b"\x02", custom_job.get_job_message()
        )
        _check(
            isinstance(from_custom.get_job_origin(), Sv2JobOrigin.SET_CUSTOM_MINING_JOB)
            and len(from_custom.get_coinbase_outputs()) == 1
            and from_custom.get_coinbase_tx_prefix_with_bip141() == b"\x01"
            and from_custom.get_coinbase_tx_suffix_with_bip141() == b"\x02",
            "an extended job built from a custom job and its parts does not carry them",
        )
        custom.prev_hash = PREV_HASH[:31]
        _expect(
            Sv2ExtendedJobError.FailedToConvertMessage,
            lambda: Sv2ExtendedJob.from_custom_job(custom, extended_prefix, _outputs(), b"", b"", message),
            "extended job from a custom job with a short prev_hash",
        )
        from_prebuilt = Sv2ExtendedJob.from_prebuilt_job(extended_prefix, prebuilt_job.get_job_message())
        _check(
            isinstance(from_prebuilt.get_job_origin(), Sv2JobOrigin.PREBUILT)
            and len(from_prebuilt.get_coinbase_outputs()) == 0
            and from_prebuilt.get_coinbase_tx_prefix_with_bip141() == message.coinbase_tx_prefix
            and from_prebuilt.get_coinbase_tx_suffix_with_bip141() == message.coinbase_tx_suffix,
            "an extended job built from a prebuilt message does not carry its bytes",
        )
        message.merkle_path = [b"\x00" * 31]
        _expect(
            Sv2ExtendedJobError.FailedToConvertMessage,
            lambda: Sv2ExtendedJob.from_prebuilt_job(extended_prefix, message),
            "extended job from a message with a short merkle path hash",
        )
        standard_from_template = Sv2StandardJob.from_template(
            _template(True), standard_prefix, _outputs(),
            standard_job.get_coinbase_tx_prefix(), standard_job.get_coinbase_tx_suffix(), standard_job.get_job_message(),
        )
        _check(
            standard_from_template.get_merkle_root() == standard_job.get_merkle_root()
            and standard_from_template.get_job_id() == standard_job.get_job_id()
            and len(standard_from_template.get_coinbase_outputs()) == 2
            and standard_from_template.get_coinbase_tx_prefix() == standard_job.get_coinbase_tx_prefix(),
            "a standard job built from its parts does not carry them",
        )
        _expect(
            Sv2StandardJobError.FailedToDeserializeCoinbaseOutputs,
            lambda: Sv2StandardJob.from_template(
                _template(True, outputs_count=2), standard_prefix, _outputs(), b"", b"", standard_job.get_job_message()
            ),
            "standard job from a template with fewer outputs than it counts",
        )
        standard_message = standard_job.get_job_message()
        standard_message.merkle_root = b"\x00" * 31
        _expect(
            Sv2StandardJobError.FailedToConvertMessage,
            lambda: Sv2StandardJob.from_template(_template(True), standard_prefix, _outputs(), b"", b"", standard_message),
            "standard job from a message with a short merkle root",
        )

        # a channel takes a job a factory built
        extended_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=22, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        standard_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=32, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )

        def extended_channel(prefix):
            return Sv2ExtendedChannelServer(
                channel_id=1,
                user_identity="test",
                extranonce_prefix=prefix,
                max_target=MAX_TARGET,
                nominal_hashrate=10_000.0,
                version_rolling_allowed=True,
                rollable_extranonce_size=20,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string="test",
                max_past_jobs=4,
            )

        channel = extended_channel(extended_allocator.allocate_extended(min_rollable_size=20))
        _check(channel.get_active_job() is None, "a new extended channel has an active job")
        group_job = factory.new_extended_job(9, _tip(), b"", _template(False), _outputs(), 22)
        channel.on_group_channel_job(group_job)
        _check(
            channel.get_active_job().get_job_id() == group_job.get_job_id()
            and channel.get_active_job().get_extranonce_prefix() == channel.get_extranonce_prefix(),
            "the extended channel did not take the job of a factory",
        )
        channel.on_group_channel_job(future_job)
        _check(
            channel.get_active_job().get_job_id() == future_job.get_job_id(),
            "the extended channel did not take a job activated outside of it",
        )
        _expect(
            Sv2ServerExtendedChannelError.InvalidJobOrigin,
            lambda: channel.on_group_channel_job(custom_job),
            "job of a custom job handed over as a group job",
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
            max_past_jobs=4,
        )
        _check(standard.get_active_job() is None, "a new standard channel has an active job")
        wide_group_job = factory.new_extended_job(9, _tip(), b"", _template(False), _outputs(), 32)
        standard.on_group_channel_job(wide_group_job)
        _check(
            standard.get_active_job().get_job_id() == wide_group_job.get_job_id(),
            "the standard channel did not take the job of a factory",
        )

        # an allocated prefix, before and after it is converted
        allocated = extended_allocator.allocate_extended(min_rollable_size=20)
        local = allocated.as_bytes()
        _expect(
            Sv2ExtranonceAllocatorError.PrefixIsAllocated,
            allocated.holds_allocator_slot,
            "holds_allocator_slot on an allocated prefix",
        )
        _expect(
            Sv2ExtranonceAllocatorError.PrefixIsAllocated,
            lambda: allocated.set_upstream_prefix(b"\xaa"),
            "set_upstream_prefix on an allocated prefix",
        )
        allocated_count = extended_allocator.allocated_count()
        allocated.convert_to_extranonce_prefix()
        _check(
            allocated.as_bytes() == local and extended_allocator.allocated_count() == allocated_count,
            "the conversion changed the prefix or its slot",
        )
        _check(allocated.holds_allocator_slot(), "a converted prefix does not hold its slot")
        _expect(
            Sv2ExtranonceAllocatorError.PrefixNotAllocated,
            allocated.convert_to_extranonce_prefix,
            "converting a prefix twice",
        )
        allocated.set_upstream_prefix(b"\xaa")
        _check(
            allocated.as_bytes() == b"\xaa" + local and allocated.upstream_prefix_len() == 1,
            "the upstream prefix was not put in front of the local bytes",
        )
        _expect(
            Sv2ExtranonceAllocatorError.ExceedsMaxLength,
            lambda: allocated.set_upstream_prefix(b"\xaa" * 32),
            "upstream prefix that makes the prefix longer than 32 bytes",
        )
        _check(allocated.as_bytes() == b"\xaa" + local, "a refused upstream prefix changed the prefix")
        _expect(
            Sv2ServerExtendedChannelError.FailedToConsumeExtranoncePrefix,
            lambda: extended_channel(allocated),
            "server channel with a converted prefix",
        )
        client = Sv2ExtendedChannelClient(
            channel_id=1, user_identity="miner", extranonce_prefix=allocated, target=MAX_TARGET, nominal_hashrate=1.0,
            version_rolling=True, rollable_extranonce_size=4, max_past_jobs=None,
        )
        _check(client.get_extranonce_prefix() == b"\xaa" + local, "a client channel did not take a converted prefix")
        _expect(
            Sv2ExtranonceAllocatorError.PrefixAlreadyConsumed,
            allocated.convert_to_extranonce_prefix,
            "converting a prefix a channel took",
        )
        _expect(
            Sv2ExtranonceAllocatorError.PrefixAlreadyConsumed,
            allocated.holds_allocator_slot,
            "holds_allocator_slot on a prefix a channel took",
        )
        _expect(
            Sv2ExtranonceAllocatorError.PrefixAlreadyConsumed,
            lambda: allocated.set_upstream_prefix(b"\xaa"),
            "set_upstream_prefix on a prefix a channel took",
        )

        # a converted prefix whose allocator is gone
        orphan_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=22, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        orphan = orphan_allocator.allocate_extended(min_rollable_size=20)
        orphan.convert_to_extranonce_prefix()
        _check(orphan.holds_allocator_slot(), "a converted prefix does not hold its slot")
        del orphan_allocator
        _check(not orphan.holds_allocator_slot(), "a prefix holds a slot in an allocator that is gone")

        # a prefix from the wire
        wire = Sv2ExtranoncePrefix.from_wire(b"\x01\x02")
        _check(not wire.holds_allocator_slot(), "a prefix from the wire holds a slot")
        _expect(
            Sv2ExtranonceAllocatorError.PrefixNotAllocated,
            wire.convert_to_extranonce_prefix,
            "converting a prefix from the wire",
        )
        wire.set_upstream_prefix(b"\x09")
        _check(
            wire.as_bytes() == b"\x09" and wire.upstream_prefix_len() == 1,
            "a prefix from the wire was not replaced as a whole",
        )
        _expect(
            Sv2ExtranonceAllocatorError.ExceedsMaxLength,
            lambda: wire.set_upstream_prefix(b"\x09" * 33),
            "upstream prefix longer than 32 bytes",
        )

        print("✓ Job factory tests passed")
        return True

    except Exception as e:
        print(f"✗ Job factory test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_job_factory()
    exit(0 if success else 1)
