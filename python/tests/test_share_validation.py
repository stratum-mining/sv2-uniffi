"""
Share validation and job storage tests for sv2-uniffi.

Shares are mined against targets easy enough for a handful of nonces to do: what a channel
accepts, remembers and counts, and which jobs it keeps.
"""

import os
import math
import struct
import traceback

from test_server_channels import NBITS, NTIME, PREV_HASH, _expect, _outputs, _prev_hash, _template

VERSION = 536870912
# half of all hashes meet it
EASY_TARGET = (b"\xff" * 31) + b"\x7f"
OTHER_PREV_HASH = bytes(reversed(PREV_HASH))
# the regtest proof of work limit, which half of all hashes meet
EASY_NBITS = 0x207FFFFF


def _set_new_prev_hash(prev_hash=PREV_HASH, nbits=NBITS):
    message = _prev_hash()
    message.prev_hash = prev_hash
    message.nbits = nbits
    return message


def test_share_validation():
    """Test what server channels accept, remember and keep."""
    try:
        from sv2 import (
            SetCustomMiningJob,
            ShareValidationError,
            ShareValidationResult,
            SubmitSharesExtended,
            SubmitSharesStandard,
            Sv2ExtendedChannelServer,
            Sv2ExtranonceAllocator,
            Sv2GroupChannelServer,
            Sv2JobFactoryError,
            Sv2ServerExtendedChannelError,
            Sv2ServerGroupChannelError,
            Sv2ServerStandardChannelError,
            Sv2StandardChannelServer,
            Sv2StandardJobError,
            sv2_seen_shares_budget,
        )

        extended_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=22, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        standard_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=32, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )

        def extended(pool_tag_string="test", max_past_jobs=None):
            return Sv2ExtendedChannelServer(
                channel_id=1,
                user_identity="test",
                extranonce_prefix=extended_allocator.allocate_extended(min_rollable_size=20),
                max_target=EASY_TARGET,
                nominal_hashrate=1.0,
                version_rolling_allowed=True,
                rollable_extranonce_size=20,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string=pool_tag_string,
                max_past_jobs=max_past_jobs,
            )

        def standard(pool_tag_string="test"):
            return Sv2StandardChannelServer(
                channel_id=2,
                user_identity="test",
                extranonce_prefix=standard_allocator.allocate_standard(),
                max_target=EASY_TARGET,
                nominal_hashrate=1.0,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string=pool_tag_string,
                max_past_jobs=None,
            )

        def group(pool_tag_string="test"):
            return Sv2GroupChannelServer(
                group_channel_id=10,
                full_extranonce_size=22,
                version_rolling_allowed=True,
                pool_tag_string=pool_tag_string,
            )

        # a tag that does not fit the coinbase scriptSig is refused when the channel is opened
        long_tag = "x" * 80
        _expect(Sv2ServerExtendedChannelError.ScriptSigSizeTooLarge, lambda: extended(long_tag), "extended channel with a long tag")
        _expect(Sv2ServerStandardChannelError.ScriptSigSizeTooLarge, lambda: standard(long_tag), "standard channel with a long tag")
        _expect(Sv2ServerGroupChannelError.ScriptSigSizeTooLarge, lambda: group(long_tag), "group channel with a long tag")
        # the tag and the full extranonce have 84 bytes between them
        full_size = extended("test").get_full_extranonce_size()
        extended("x" * (84 - full_size))
        _expect(
            Sv2ServerExtendedChannelError.ScriptSigSizeTooLarge,
            lambda: extended("x" * (85 - full_size)),
            "extended channel with a tag one byte past the budget",
        )

        def put_on_tip(channel, prev_hash, nbits=NBITS):
            # the same template every time, so the same header on the same prev_hash
            channel.on_new_template(_template(future=True), _outputs())
            channel.on_set_new_prev_hash(_set_new_prev_hash(prev_hash, nbits))
            return channel.get_active_job().get_job_id()

        def submit(channel, job_id, nonce):
            # the result of an accepted share, or the reason of a refused one
            try:
                return channel.validate_share(
                    SubmitSharesExtended(
                        channel_id=1,
                        sequence_number=nonce,
                        job_id=job_id,
                        nonce=nonce,
                        ntime=NTIME,
                        version=VERSION,
                        extranonce=b"\x00" * 20,
                    )
                )
            except Sv2ServerExtendedChannelError.ShareValidationFailed as e:
                return e.error

        def accepted(result):
            return not isinstance(result, ShareValidationError)

        def refused_as(result, reason):
            return isinstance(result, ShareValidationError) and result == reason

        # the setters make the same check: a tag of 60 characters leaves no room for a longer
        # extranonce
        tight = extended("x" * 60)
        tight_prefix = tight.get_extranonce_prefix()
        _expect(
            Sv2ServerExtendedChannelError.ScriptSigSizeTooLarge,
            lambda: tight.set_upstream_extranonce_prefix(b"\x01" * 4),
            "upstream prefix that does not fit the scriptSig",
        )
        longer_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF" * 9, total_extranonce_len=30, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        _expect(
            Sv2ServerExtendedChannelError.ScriptSigSizeTooLarge,
            lambda: tight.set_extranonce_prefix(longer_allocator.allocate_extended(min_rollable_size=20)),
            "extranonce prefix that does not fit the scriptSig",
        )
        if tight.get_extranonce_prefix() != tight_prefix:
            raise Exception("a refused prefix changed the channel")
        # a prefix that passes 32 bytes with the channel's rollable size is refused
        roomy = extended("test")
        wide_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF" * 20, total_extranonce_len=32, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        wide_prefix = wide_allocator.allocate_extended(min_rollable_size=11)
        if wide_prefix.len() + roomy.get_rollable_extranonce_size() <= 32:
            raise Exception("the prefix and the rollable size do not pass 32 bytes")
        _expect(
            Sv2ServerExtendedChannelError.ExtranoncePrefixTooLarge,
            lambda: roomy.set_extranonce_prefix(wide_prefix),
            "extranonce prefix that passes 32 bytes with the rollable size",
        )
        # a standard channel with room for it takes the upstream's bytes in front of its prefix
        short_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=8, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        short_standard = Sv2StandardChannelServer(
            channel_id=2,
            user_identity="test",
            extranonce_prefix=short_allocator.allocate_standard(),
            max_target=EASY_TARGET,
            nominal_hashrate=1.0,
            share_batch_size=2,
            expected_share_per_minute=1.0,
            pool_tag_string="test",
            max_past_jobs=None,
        )
        short_prefix = short_standard.get_extranonce_prefix()
        short_standard.set_upstream_extranonce_prefix(b"\x01\x02")
        if short_standard.get_extranonce_prefix() != b"\x01\x02" + short_prefix:
            raise Exception("the upstream prefix was not put in front of the standard channel's")

        sized_group = group()
        sized_group.set_full_extranonce_size(80)
        _expect(
            Sv2ServerGroupChannelError.ScriptSigSizeTooLarge,
            lambda: sized_group.set_full_extranonce_size(91),
            "full extranonce size that does not fit the scriptSig",
        )
        if sized_group.get_full_extranonce_size() != 80:
            raise Exception("a refused full extranonce size changed the group channel")

        # a standard channel imports the job an extended channel of the same full extranonce
        # size holds, with that job's id and coinbase outputs
        shared_allocator = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=22, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )

        def importing_standard():
            return Sv2StandardChannelServer(
                channel_id=2,
                user_identity="test",
                extranonce_prefix=shared_allocator.allocate_standard(),
                max_target=EASY_TARGET,
                nominal_hashrate=1.0,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string="other",
                max_past_jobs=None,
            )

        source = Sv2ExtendedChannelServer(
            channel_id=1,
            user_identity="test",
            extranonce_prefix=shared_allocator.allocate_extended(
                min_rollable_size=shared_allocator.rollable_extranonce_size()
            ),
            max_target=EASY_TARGET,
            nominal_hashrate=1.0,
            version_rolling_allowed=True,
            rollable_extranonce_size=shared_allocator.rollable_extranonce_size(),
            share_batch_size=2,
            expected_share_per_minute=1.0,
            pool_tag_string="test",
            max_past_jobs=None,
        )
        source.on_new_template(_template(future=True), _outputs())
        source.on_set_new_prev_hash(_set_new_prev_hash())
        source_job = source.get_active_job()

        def outputs(job):
            return [(output.value, output.script_pubkey) for output in job.get_coinbase_outputs()]

        importer = importing_standard()
        importer.on_set_new_prev_hash(_set_new_prev_hash())
        importer.on_group_channel_job(source_job)
        imported = importer.get_active_job()
        if imported.get_job_id() != source_job.get_job_id():
            raise Exception("the imported job has another id")
        if not outputs(imported) or outputs(imported) != outputs(source_job):
            raise Exception("the imported job does not have the coinbase outputs of the job it was built from")

        # a job below the importing channel's chain tip is refused
        ahead = importing_standard()
        later_tip = _set_new_prev_hash()
        later_tip.ntime_start = NTIME + 10
        ahead.on_set_new_prev_hash(later_tip)
        _expect(
            Sv2ServerStandardChannelError.JobNtimeStartBelowChainTip,
            lambda: ahead.on_group_channel_job(source_job),
            "group job below the standard channel's chain tip",
        )

        # the job a group channel builds goes to its member channels as it is: an extended and
        # a standard channel of the group's full extranonce size take it under the group's id
        fan_out_group = group()
        fan_out_group.on_new_template(_template(future=True), _outputs())
        fan_out_group.on_set_new_prev_hash(_set_new_prev_hash())
        group_job = fan_out_group.get_active_job()
        if group_job.is_future():
            raise Exception("the group's active job is a future job")
        member_extended = extended()
        member_extended.on_set_new_prev_hash(_set_new_prev_hash())
        member_extended.on_group_channel_job(group_job)
        if member_extended.get_active_job().get_job_id() != group_job.get_job_id():
            raise Exception("the extended channel did not take the group's job under its id")
        member_standard = importing_standard()
        member_standard.on_set_new_prev_hash(_set_new_prev_hash())
        member_standard.on_group_channel_job(group_job)
        if member_standard.get_active_job().get_job_id() != group_job.get_job_id():
            raise Exception("the standard channel did not take the group's job under its id")
        fan_out_group.on_new_template(_template(future=True), _outputs())
        future_group_job_id = fan_out_group.get_future_job_id_from_template_id(1)
        if not fan_out_group.get_future_job(future_group_job_id).is_future():
            raise Exception("the group's future job is not a future job")
        if fan_out_group.get_future_job(12345) is not None:
            raise Exception("the group has a future job it was not given")

        # a future template with the template_id of a kept future job replaces that job
        replaced = extended()
        replaced.on_new_template(_template(future=True), _outputs())
        first_job_id = replaced.get_future_job_id_from_template_id(1)
        replaced.on_new_template(_template(future=True), _outputs())
        second_job_id = replaced.get_future_job_id_from_template_id(1)
        if second_job_id == first_job_id or replaced.get_future_job(first_job_id) is not None:
            raise Exception("the future job of a reused template_id was kept")
        if replaced.get_future_job(second_job_id) is None:
            raise Exception("the future job that replaced another is not kept")

        # a future job under the job id of a kept future job replaces it, and the template of
        # the replaced job no longer leads to a job
        def first_future_job_of_a_group(template_id):
            source_group = group()
            template = _template(future=True)
            template.template_id = template_id
            source_group.on_new_template(template, _outputs())
            return source_group.get_future_job(source_group.get_future_job_id_from_template_id(template_id))

        earlier, later = first_future_job_of_a_group(1), first_future_job_of_a_group(2)
        if earlier.get_job_id() != later.get_job_id():
            raise Exception("the first future jobs of two groups do not share a job id")
        renamed = extended()
        renamed.on_group_channel_job(earlier)
        if renamed.get_future_job_id_from_template_id(1) != earlier.get_job_id():
            raise Exception("an imported future job is not found by its template_id")
        renamed.on_group_channel_job(later)
        if renamed.get_future_job_id_from_template_id(1) is not None:
            raise Exception("the template of a future job replaced under its job id still leads to a job")
        if renamed.get_future_job_id_from_template_id(2) != later.get_job_id():
            raise Exception("the future job that took a job id is not found by its template_id")

        # a job imported under the id of a stale job replaces it: shares that name the id
        # are validated against the imported job
        reusing = extended()
        reusing.set_target(EASY_TARGET)
        stale_job_id = put_on_tip(reusing, PREV_HASH)
        put_on_tip(reusing, OTHER_PREV_HASH)
        if not refused_as(submit(reusing, stale_job_id, 0), ShareValidationError.STALE):
            raise Exception("the job of the tip the channel left is not stale")
        same_id_group = group()
        same_id_group.on_new_template(_template(future=True), _outputs())
        same_id_group.on_set_new_prev_hash(_set_new_prev_hash(OTHER_PREV_HASH))
        same_id_job = same_id_group.get_active_job()
        if same_id_job.get_job_id() != stale_job_id:
            raise Exception("the group's first job does not have the id of the channel's first job")
        reusing.on_group_channel_job(same_id_job)
        outcomes = [submit(reusing, stale_job_id, n) for n in range(1, 60)]
        if any(refused_as(o, ShareValidationError.STALE) for o in outcomes) or not any(accepted(o) for o in outcomes):
            raise Exception("shares on a job imported under a stale id were not validated against it")

        # the job declaration client constructors add the miner's tag after the pool's
        jdc_extended = Sv2ExtendedChannelServer.new_for_job_declaration_client(
            channel_id=1,
            user_identity="test",
            extranonce_prefix=extended_allocator.allocate_extended(min_rollable_size=20),
            max_target=EASY_TARGET,
            nominal_hashrate=1.0,
            version_rolling_allowed=True,
            rollable_extranonce_size=20,
            share_batch_size=2,
            expected_share_per_minute=1.0,
            pool_tag_string="pool",
            miner_tag_string="miner",
            max_past_jobs=None,
        )
        jdc_standard = Sv2StandardChannelServer.new_for_job_declaration_client(
            channel_id=2,
            user_identity="test",
            extranonce_prefix=standard_allocator.allocate_standard(),
            max_target=EASY_TARGET,
            nominal_hashrate=1.0,
            share_batch_size=2,
            expected_share_per_minute=1.0,
            pool_tag_string=None,
            miner_tag_string="miner",
            max_past_jobs=None,
        )
        jdc_group = Sv2GroupChannelServer.new_for_job_declaration_client(
            group_channel_id=10,
            full_extranonce_size=22,
            version_rolling_allowed=True,
            pool_tag_string="pool",
            miner_tag_string="miner",
        )
        for channel, tag in ((jdc_extended, b"Sv2/pool/miner/"), (jdc_group, b"Sv2/pool/miner/")):
            channel.on_new_template(_template(future=True), _outputs())
            channel.on_set_new_prev_hash(_set_new_prev_hash())
            if tag not in channel.get_active_job().get_job_message().coinbase_tx_prefix:
                raise Exception(f"the coinbase does not carry the tags as {tag}")
        jdc_standard.on_new_template(_template(future=True), _outputs())
        jdc_standard.on_set_new_prev_hash(_set_new_prev_hash())
        jdc_standard_job = jdc_standard.get_active_job()
        if b"Sv2//miner/" not in jdc_standard_job.get_coinbase_tx_prefix():
            raise Exception("the coinbase does not carry the miner's tag as Sv2//miner/")

        # what a job tells about itself
        told = jdc_extended.get_active_job()
        told_message = told.get_job_message()
        if told.get_version() != VERSION or not told.version_rolling_allowed() or told.get_merkle_path() != []:
            raise Exception("the extended job does not tell its version, rolling policy and merkle path")
        if told.get_coinbase_tx_prefix_without_bip141() != told_message.coinbase_tx_prefix:
            raise Exception("the coinbase prefix without BIP141 data is not the one of the job message")
        if told.get_coinbase_tx_suffix_without_bip141() != told_message.coinbase_tx_suffix:
            raise Exception("the coinbase suffix without BIP141 data is not the one of the job message")
        if told.get_coinbase_tx_prefix_with_bip141()[4:6] != b"\x00\x01":
            raise Exception("the coinbase prefix with BIP141 data has no marker and flag")
        if len(told.get_coinbase_tx_suffix_with_bip141()) <= len(told_message.coinbase_tx_suffix):
            raise Exception("the coinbase suffix with BIP141 data has no witness")
        if jdc_standard_job.get_merkle_root() != jdc_standard_job.get_job_message().merkle_root:
            raise Exception("the standard job's merkle root is not the one of its message")

        if sv2_seen_shares_budget(1.0) != 4096:
            raise Exception("the seen shares budget of a channel at one share per minute is not 4096")
        # the channel constructors take the rate as a 32-bit float and widen it: the budget of a
        # channel is the one at that value, not the one at the 64-bit value it was rounded from
        if sv2_seen_shares_budget(3.415) != 4098:
            raise Exception(f"the seen shares budget at 3.415 shares per minute is {sv2_seen_shares_budget(3.415)}")
        widened = struct.unpack("f", struct.pack("f", 3.415))[0]
        if sv2_seen_shares_budget(widened) != 4097:
            raise Exception(f"the seen shares budget of a channel at 3.415 shares per minute is {sv2_seen_shares_budget(widened)}")

        # an accepted share, the batch it starts, and its duplicates
        channel = extended()
        channel.set_target(EASY_TARGET)
        job_id = put_on_tip(channel, PREV_HASH)
        nonce = next(n for n in range(1000) if accepted(submit(channel, job_id, n)))
        if any(accepted(submit(channel, job_id, n)) for n in range(nonce)):
            raise Exception("a share that did not meet the target was accepted on a second try")
        if not refused_as(submit(channel, job_id, nonce), ShareValidationError.DUPLICATE_SHARE):
            raise Exception("an accepted share was accepted again")
        accounting = channel.get_share_accounting()
        if accounting.get_shares_accepted() != 1 or accounting.should_acknowledge():
            raise Exception("one accepted share does not fill a batch of two")
        if accounting.get_rejected_shares_error_count("duplicate-share") != 1:
            raise Exception("the duplicate share was not counted")
        if not channel.close_partial_share_batch():
            raise Exception("a batch with an accepted share needs a SubmitShares.Success")
        if channel.get_share_accounting().get_last_batch_accepted() != 1:
            raise Exception("the closed batch does not report its share")
        # the work of a batch is whole, as SubmitShares.Success carries it: a share worth less
        # than 1 adds to the channel's sum and leaves the batch at 0
        closed = channel.get_share_accounting()
        if not 0.0 < closed.get_share_work_sum() < 1.0 or closed.get_last_batch_work_sum() != 0:
            raise Exception("the work of a batch is not the truncated work of its shares")
        if channel.close_partial_share_batch():
            raise Exception("a batch closed already needs no other SubmitShares.Success")

        # the share is still a duplicate when the channel returns to the prev_hash it was
        # accepted on, on a job that gives it the same header
        put_on_tip(channel, OTHER_PREV_HASH)
        if not refused_as(submit(channel, job_id, nonce), ShareValidationError.STALE):
            raise Exception("a share on the job of a tip the channel left is not stale")
        same_header_job_id = put_on_tip(channel, PREV_HASH)
        if not refused_as(submit(channel, same_header_job_id, nonce), ShareValidationError.DUPLICATE_SHARE):
            raise Exception("a share accepted on a prev_hash was accepted again on returning to it")

        # the channel refuses shares once it remembers as many as its budget allows
        budget_channel = extended()
        budget_channel.set_target(EASY_TARGET)
        budget_job_id = put_on_tip(budget_channel, PREV_HASH)
        exhausted = False
        for n in range(30_000):
            if refused_as(submit(budget_channel, budget_job_id, n), ShareValidationError.SEEN_SHARES_BUDGET_EXHAUSTED):
                exhausted = True
                break
        accounting = budget_channel.get_share_accounting()
        if not exhausted or not accounting.is_seen_shares_budget_exhausted():
            raise Exception("the seen shares budget was not exhausted")
        if accounting.get_shares_accepted() != 4096:
            raise Exception(f"{accounting.get_shares_accepted()} shares accepted before the budget, want 4096")

        # a share that meets the network target is a block, also when it misses the job
        # target, which no hash meets here
        block_channel = extended()
        block_channel.set_target(b"\x01" + b"\x00" * 31)
        block_job_id = put_on_tip(block_channel, PREV_HASH, EASY_NBITS)
        results = [submit(block_channel, block_job_id, n) for n in range(200)]
        blocks = [r for r in results if isinstance(r, ShareValidationResult.BLOCK_FOUND)]
        if len(blocks) < 50 or any(accepted(r) and r not in blocks for r in results):
            raise Exception(f"{len(blocks)} blocks out of 200 nonces, want about half and no other share")
        # the template's outputs hold a witness commitment, so the coinbase has a witness: the
        # marker and flag bytes follow its version
        if blocks[0].coinbase[4:6] != b"\x00\x01":
            raise Exception("the coinbase of a template with a witness commitment has no witness")
        if blocks[0].template_id != 1 or not blocks[0].coinbase or len(blocks[0].share_hash) != 32:
            raise Exception("a found block does not carry its template, coinbase and hash")
        accounting = block_channel.get_share_accounting()
        if accounting.get_blocks_found() != len(blocks) or accounting.get_shares_accepted() != len(blocks):
            raise Exception("the blocks were not all counted as blocks and as accepted shares")
        # none of these blocks meets the job target, so each is credited the network
        # difficulty, which is 2^-31 for 0x207fffff
        if abs(accounting.get_share_work_sum() * 2**31 - len(blocks)) > 0.5:
            raise Exception(f"blocks were not credited the network difficulty: {accounting.get_share_work_sum()}")
        if accounting.get_best_diff() <= 0:
            raise Exception("a block was not counted in best_diff")

        # a block closes the batch it lands in, full or not: its SubmitShares.Success is sent
        # then, and there is nothing left to close
        lone_block_channel = extended()
        lone_block_channel.set_target(b"\x01" + b"\x00" * 31)
        lone_block_job_id = put_on_tip(lone_block_channel, PREV_HASH, EASY_NBITS)
        if not any(
            isinstance(submit(lone_block_channel, lone_block_job_id, n), ShareValidationResult.BLOCK_FOUND)
            for n in range(200)
        ):
            raise Exception("no block out of 200 nonces")
        accounting = lone_block_channel.get_share_accounting()
        if accounting.get_last_batch_accepted() != 1 or accounting.should_acknowledge():
            raise Exception("one block does not make a batch of one share that is not full")
        if lone_block_channel.close_partial_share_batch():
            raise Exception("the batch a block closed was closed again")

        # without a witness commitment in the template's outputs the coinbase has no witness
        bare_channel = extended()
        bare_channel.set_target(b"\x01" + b"\x00" * 31)
        bare_template = _template(future=True)
        bare_template.coinbase_tx_outputs_count = 0
        bare_template.coinbase_tx_outputs = b""
        bare_channel.on_new_template(bare_template, _outputs())
        bare_channel.on_set_new_prev_hash(_set_new_prev_hash(PREV_HASH, EASY_NBITS))
        bare_job_id = bare_channel.get_active_job().get_job_id()
        bare_block = next(
            r
            for r in (submit(bare_channel, bare_job_id, n) for n in range(200))
            if isinstance(r, ShareValidationResult.BLOCK_FOUND)
        )
        if bare_block.coinbase[4:6] == b"\x00\x01" or bare_block.coinbase[4] != 1:
            raise Exception("the coinbase of a template without a witness commitment has a witness")

        # a template that is not a future one needs the chain tip, and one whose coinbase
        # prefix does not fit the coinbase scriptSig is refused
        for channel, error in (
            (extended(), Sv2ServerExtendedChannelError),
            (standard(), Sv2ServerStandardChannelError),
            (group(), Sv2ServerGroupChannelError),
        ):
            _expect(
                error.ChainTipNotSet,
                lambda: channel.on_new_template(_template(future=False), _outputs()),
                "template that is not a future one without a chain tip",
            )
            long_prefix_template = _template(future=True)
            long_prefix_template.coinbase_prefix = b"\x00" * 70
            _expect(
                error.JobFactoryError,
                lambda: channel.on_new_template(long_prefix_template, _outputs()),
                "template with a 70 byte coinbase prefix",
                inner=Sv2JobFactoryError.ScriptSigSizeTooLarge,
            )

        # past jobs are kept up to max_past_jobs
        capped = extended(max_past_jobs=1)
        job_ids = [put_on_tip(capped, PREV_HASH)]
        for _ in range(2):
            capped.on_new_template(_template(future=False), _outputs())
            job_ids.append(capped.get_active_job().get_job_id())
        if [capped.get_past_job(job_id) is not None for job_id in job_ids] != [False, True, False]:
            raise Exception("max_past_jobs=1 did not keep exactly the last past job")
        # a share on the job that was dropped is a share on a job the channel does not know
        if not refused_as(submit(capped, job_ids[0], 0), ShareValidationError.INVALID_JOB_ID):
            raise Exception("a share on an evicted job was not refused as an unknown job")
        if capped.get_share_accounting().get_rejected_shares_error_count("invalid-job-id") != 1:
            raise Exception("the share on an evicted job was not counted as invalid-job-id")

        # future jobs are kept up to 16
        futures = extended()
        for template_id in range(1, 18):
            template = _template(future=True)
            template.template_id = template_id
            futures.on_new_template(template, _outputs())
        if futures.get_future_job_id_from_template_id(1) is not None:
            raise Exception("the oldest of 17 future jobs was kept")
        if futures.get_future_job_id_from_template_id(2) is None or futures.get_future_job_id_from_template_id(17) is None:
            raise Exception("one of the 16 newest future jobs was dropped")

        # the pool tag goes into the coinbase scriptSig as Sv2/<tag>//
        tagged = extended()
        put_on_tip(tagged, PREV_HASH)
        if b"Sv2/test//" not in tagged.get_active_job().get_job_message().coinbase_tx_prefix:
            raise Exception("the coinbase does not carry the pool tag as Sv2/test//")

        # a SetNewPrevHash that names a template none of the kept future jobs is of fails,
        # and leaves the chain tip as it was
        for channel, error in (
            (extended(), Sv2ServerExtendedChannelError),
            (standard(), Sv2ServerStandardChannelError),
            (group(), Sv2ServerGroupChannelError),
        ):
            channel.on_new_template(_template(future=True), _outputs())
            unknown_template = _set_new_prev_hash()
            unknown_template.template_id = 99
            _expect(
                error.TemplateIdNotFound,
                lambda: channel.on_set_new_prev_hash(unknown_template),
                "SetNewPrevHash that names no kept template",
            )
            if channel.get_chain_tip() is not None:
                raise Exception("a refused SetNewPrevHash set the chain tip")

        # a channel of another full extranonce size is not added to a group
        sized = group()
        _expect(
            Sv2ServerGroupChannelError.FullExtranonceSizeMismatch,
            lambda: sized.add_channel_id(5, 23),
            "channel of another full extranonce size",
        )
        if sized.has_channel_id(5) or not sized.is_empty():
            raise Exception("a refused channel was added to the group")

        # a SetNewPrevHash with no future job kept is applied, and the active job goes
        for channel, error in (
            (extended(), Sv2ServerExtendedChannelError.FailedToGetActiveJob),
            (group(), Sv2ServerGroupChannelError.FailedToGetActiveJob),
            (standard(), Sv2ServerStandardChannelError.FailedToGetActiveJob),
        ):
            channel.on_set_new_prev_hash(_set_new_prev_hash())
            if channel.get_chain_tip().prev_hash != PREV_HASH:
                raise Exception("a SetNewPrevHash with no future job did not set the chain tip")
            channel.on_new_template(_template(future=False), _outputs())
            channel.get_active_job()
            channel.on_set_new_prev_hash(_set_new_prev_hash(OTHER_PREV_HASH))
            if channel.get_chain_tip().prev_hash != OTHER_PREV_HASH:
                raise Exception("a SetNewPrevHash with no future job did not move the chain tip")
            _expect(error, channel.get_active_job, "active job after the chain tip moved without a future job")

        # a custom job whose coinbase prefix does not fit the coinbase scriptSig is refused
        def custom_job(coinbase_prefix):
            return SetCustomMiningJob(
                channel_id=1,
                request_id=1,
                mining_job_token=b"",
                version=VERSION,
                prev_hash=PREV_HASH,
                ntime_start=NTIME,
                nbits=NBITS,
                coinbase_tx_version=2,
                coinbase_prefix=coinbase_prefix,
                coinbase_tx_input_nsequence=4294967295,
                coinbase_tx_outputs=bytes([
                    2, 0, 242, 5, 42, 1, 0, 0, 0, 22, 0, 20, 235, 225, 183, 220, 194, 147, 204,
                    170, 14, 231, 67, 168, 111, 137, 223, 130, 88, 194, 8, 252, 0, 0, 0, 0, 0, 0,
                    0, 0, 38, 106, 36, 170, 33, 169, 237, 226, 246, 28, 63, 113, 209, 222, 253,
                    63, 169, 153, 223, 163, 105, 83, 117, 92, 105, 6, 137, 121, 153, 98, 180,
                    139, 235, 216, 54, 151, 78, 140, 249,
                ]),
                coinbase_tx_locktime=0,
                merkle_path=[],
            )

        custom = extended()
        custom.on_set_custom_mining_job(custom_job(b"\x00" * 2))
        _expect(
            Sv2ServerExtendedChannelError.JobFactoryError,
            lambda: custom.on_set_custom_mining_job(custom_job(b"\x00" * 90)),
            "custom job with a 90 byte coinbase prefix",
            inner=Sv2JobFactoryError.ScriptSigSizeTooLarge,
        )

        # a custom job goes stale when the chain tip moves, and a share on it is told so
        moved = extended()
        moved_job_id = moved.on_set_custom_mining_job(custom_job(b"\x00" * 2))
        moved.on_set_new_prev_hash(_set_new_prev_hash(OTHER_PREV_HASH))
        if not refused_as(submit(moved, moved_job_id, 0), ShareValidationError.STALE):
            raise Exception("a share on a custom job of the tip the channel left is not stale")

        # a job imported under the id of a past job replaces it
        past_namesake = extended()
        first_id = put_on_tip(past_namesake, PREV_HASH)
        past_namesake.on_new_template(_template(future=False), _outputs())
        second_id = past_namesake.get_active_job().get_job_id()
        if past_namesake.get_past_job(first_id) is None:
            raise Exception("the job a template replaced is not a past job")
        namesake_group = group()
        namesake_group.on_new_template(_template(future=True), _outputs())
        namesake_group.on_set_new_prev_hash(_set_new_prev_hash())
        namesake = namesake_group.get_active_job()
        if namesake.get_job_id() != first_id:
            raise Exception("the group's first job does not have the id of the channel's first job")
        past_namesake.on_group_channel_job(namesake)
        if past_namesake.get_active_job().get_job_id() != first_id:
            raise Exception("the imported job is not the active job")
        if past_namesake.get_past_job(first_id) is not None:
            raise Exception("the past job the imported job shares its id with was kept")
        if past_namesake.get_past_job(second_id) is None:
            raise Exception("the job the imported job replaced is not a past job")

        # the tag pushed into the scriptSig, `Sv2/<pool tag>/<miner tag>/`, is at most 75 bytes:
        # a longer one passes the constructor and is refused when a job is built
        def tagged_group(tag_len):
            return Sv2GroupChannelServer(
                group_channel_id=10, full_extranonce_size=10, version_rolling_allowed=True,
                pool_tag_string="x" * tag_len,
            )
        short_prefix_template = _template(future=True)
        short_prefix_template.coinbase_prefix = b"\x00" * 4
        tagged_group(69).on_new_template(short_prefix_template, _outputs())
        long_tagged = tagged_group(70)
        _expect(
            Sv2ServerGroupChannelError.JobFactoryError,
            lambda: long_tagged.on_new_template(short_prefix_template, _outputs()),
            "template on a group whose tag is longer than a push of 75 bytes",
            inner=Sv2JobFactoryError.CoinbaseTxPrefixError,
        )

        # a SetNewPrevHash that is refused leaves the active job as it was: its target is kept
        # and its shares are accepted
        kept = extended()
        kept.set_target(EASY_TARGET)
        kept_job_id = put_on_tip(kept, PREV_HASH)
        later_template = _template(future=True)
        later_template.template_id = 5
        kept.on_new_template(later_template, _outputs())
        unknown_template = _set_new_prev_hash(OTHER_PREV_HASH)
        unknown_template.template_id = 99
        _expect(
            Sv2ServerExtendedChannelError.TemplateIdNotFound,
            lambda: kept.on_set_new_prev_hash(unknown_template),
            "SetNewPrevHash that names no kept template, with an active job",
        )
        if kept.get_chain_tip().prev_hash != PREV_HASH or kept.get_job_target(kept_job_id) is None:
            raise Exception("a refused SetNewPrevHash changed the chain tip or dropped a job target")
        if not any(accepted(submit(kept, kept_job_id, n)) for n in range(200)):
            raise Exception("no share out of 200 was accepted on the active job after a refused SetNewPrevHash")

        # a second custom job on the same chain tip makes the first a past job, whose shares
        # are still accepted; one that changes prev_hash, nbits or ntime_start makes it stale
        same_tip = extended()
        same_tip.set_target(EASY_TARGET)
        first_custom = same_tip.on_set_custom_mining_job(custom_job(b"\x00" * 2))
        second_custom = same_tip.on_set_custom_mining_job(custom_job(b"\x00" * 2))
        if first_custom == second_custom or same_tip.get_past_job(first_custom) is None:
            raise Exception("a second custom job on the same chain tip did not make the first a past job")
        if not any(accepted(submit(same_tip, first_custom, n)) for n in range(200)):
            raise Exception("no share out of 200 was accepted on a past custom job")
        for field, value in (("prev_hash", OTHER_PREV_HASH), ("nbits", EASY_NBITS), ("ntime_start", NTIME + 1)):
            other_tip = extended()
            left_custom = other_tip.on_set_custom_mining_job(custom_job(b"\x00" * 2))
            next_custom = custom_job(b"\x00" * 2)
            setattr(next_custom, field, value)
            other_tip.on_set_custom_mining_job(next_custom)
            if other_tip.get_past_job(left_custom) is not None:
                raise Exception(f"a custom job with another {field} kept the job before it as a past job")
            if not refused_as(submit(other_tip, left_custom, 0), ShareValidationError.STALE):
                raise Exception(f"a share on the job a custom job with another {field} replaced is not stale")

        # a standard channel does not take a custom job, which belongs to one extended channel
        _expect(
            Sv2ServerStandardChannelError.StandardJobError,
            lambda: standard().on_group_channel_job(same_tip.get_active_job()),
            "custom job handed to a standard channel",
            inner=Sv2StandardJobError.InvalidJobOrigin,
        )

        _expect(
            Sv2ServerExtendedChannelError.InvalidJobOrigin,
            lambda: extended().on_group_channel_job(same_tip.get_active_job()),
            "custom job handed to another extended channel",
        )
        # nor a job of another full extranonce size, whose coinbase does not hold together
        # around the standard channel's prefix
        _expect(
            Sv2ServerStandardChannelError.StandardJobError,
            lambda: standard().on_group_channel_job(kept.get_active_job()),
            "job of another full extranonce size handed to a standard channel",
            inner=Sv2StandardJobError.FailedToCalculateMerkleRoot,
        )

        # a job keeps the target the channel had when the job was created
        HARDER_TARGET = (b"\xff" * 31) + b"\x3f"
        retargeted = extended()
        retargeted.set_target(EASY_TARGET)
        easy_job_id = put_on_tip(retargeted, PREV_HASH)
        retargeted.set_target(HARDER_TARGET)
        retargeted.on_new_template(_template(future=False), _outputs())
        harder_job_id = retargeted.get_active_job().get_job_id()
        if retargeted.get_job_target(easy_job_id) != EASY_TARGET or retargeted.get_job_target(harder_job_id) != HARDER_TARGET:
            raise Exception("a job did not keep the target the channel had when it was created")

        # and so does a job of a standard channel, which tells the target of each by its id
        std_retargeted = standard()
        std_retargeted.set_target(EASY_TARGET)
        std_easy_job_id = put_on_tip(std_retargeted, PREV_HASH)
        std_retargeted.set_target(HARDER_TARGET)
        std_retargeted.on_new_template(_template(future=False), _outputs())
        std_harder_job_id = std_retargeted.get_active_job().get_job_id()
        if (
            std_retargeted.get_job_target(std_easy_job_id) != EASY_TARGET
            or std_retargeted.get_job_target(std_harder_job_id) != HARDER_TARGET
            or std_retargeted.get_job_target(12345) is not None
        ):
            raise Exception("a standard job did not keep the target the channel had when it was created")

        # a standard channel's batch with one accepted share is closed before it is full, once
        def std_accepted(n):
            try:
                std_retargeted.validate_share(
                    SubmitSharesStandard(
                        channel_id=2, sequence_number=n, job_id=std_harder_job_id, nonce=n, ntime=NTIME, version=VERSION
                    )
                )
                return True
            except Sv2ServerStandardChannelError.ShareValidationFailed:
                return False

        if not any(std_accepted(n) for n in range(200)):
            raise Exception("no share out of 200 was accepted on the standard channel")
        if std_retargeted.get_share_accounting().should_acknowledge():
            raise Exception("one accepted share fills a standard batch of two")
        if not std_retargeted.close_partial_share_batch():
            raise Exception("a standard batch with an accepted share needs a SubmitShares.Success")
        if std_retargeted.get_share_accounting().get_last_batch_accepted() != 1:
            raise Exception("the closed standard batch does not report its share")
        if std_retargeted.close_partial_share_batch():
            raise Exception("a standard batch closed already needs no other SubmitShares.Success")

        # a change of chain tip with the past jobs at their cap makes every one of them stale,
        # the oldest included
        full = extended(max_past_jobs=1)
        full_ids = [put_on_tip(full, PREV_HASH)]
        for _ in range(2):
            full.on_new_template(_template(future=False), _outputs())
            full_ids.append(full.get_active_job().get_job_id())
        next_template = _template(future=True)
        next_template.template_id = 7
        full.on_new_template(next_template, _outputs())
        next_tip = _set_new_prev_hash(OTHER_PREV_HASH)
        next_tip.template_id = 7
        full.on_set_new_prev_hash(next_tip)
        for stale_id in full_ids[1:]:
            if not refused_as(submit(full, stale_id, 0), ShareValidationError.STALE):
                raise Exception("a share on a job of the chain tip the channel left is not stale")

        # a share is bounded by the ntime_start of its job, also when the channel's chain tip
        # has an earlier one: a group's job taken before the channel is told of the new tip
        ahead_group = group()
        ahead_group.on_new_template(_template(future=True), _outputs())
        ahead_tip = _set_new_prev_hash()
        ahead_tip.ntime_start = NTIME + 600
        ahead_group.on_set_new_prev_hash(ahead_tip)
        behind = extended()
        behind.set_target(EASY_TARGET)
        put_on_tip(behind, PREV_HASH)
        behind.on_group_channel_job(ahead_group.get_active_job())
        ahead_job_id = behind.get_active_job().get_job_id()
        if behind.get_chain_tip().ntime_start != NTIME or behind.get_active_job().get_ntime_start() != NTIME + 600:
            raise Exception("the imported job does not carry an ntime_start past the channel's chain tip")

        def submit_at(ntime, nonce):
            try:
                return behind.validate_share(
                    SubmitSharesExtended(
                        channel_id=1, sequence_number=nonce, job_id=ahead_job_id, nonce=nonce,
                        ntime=ntime, version=VERSION, extranonce=b"\x00" * 20,
                    )
                )
            except Sv2ServerExtendedChannelError.ShareValidationFailed as e:
                return e.error

        if not all(refused_as(submit_at(NTIME + 599, n), ShareValidationError.INVALID) for n in range(20)):
            raise Exception("a share below its job's ntime_start was not refused")
        if not any(accepted(submit_at(NTIME + 600, n)) for n in range(200)):
            raise Exception("no share out of 200 was accepted at its job's ntime_start")

        # a custom job's coinbase has a witness when its outputs carry a commitment, and none
        # when they do not
        witnessed = extended()
        witnessed.on_set_custom_mining_job(custom_job(b"\x00" * 2))
        if witnessed.get_active_job().get_coinbase_tx_prefix_with_bip141()[4:6] != b"\x00\x01":
            raise Exception("the coinbase of a custom job with a witness commitment has no witness")
        bare_custom = custom_job(b"\x00" * 2)
        bare_custom.coinbase_tx_outputs = bytes([1]) + bare_custom.coinbase_tx_outputs[1:32]
        witnessed.on_set_custom_mining_job(bare_custom)
        if witnessed.get_active_job().get_coinbase_tx_prefix_with_bip141()[4:6] == b"\x00\x01":
            raise Exception("the coinbase of a custom job without a witness commitment has a witness")

        # the largest finite hashrate opens and updates a channel
        largest = 3.4028234663852886e38
        for channel in (extended(), standard()):
            channel.update_channel(largest, None)
            if channel.get_nominal_hashrate() != largest:
                raise Exception("the largest finite hashrate was not taken")
        Sv2StandardChannelServer(
            channel_id=2, user_identity="test", extranonce_prefix=standard_allocator.allocate_standard(),
            max_target=EASY_TARGET, nominal_hashrate=largest, share_batch_size=2,
            expected_share_per_minute=1.0, pool_tag_string="test", max_past_jobs=None,
        )
        Sv2ExtendedChannelServer(
            channel_id=1, user_identity="test",
            extranonce_prefix=extended_allocator.allocate_extended(min_rollable_size=20),
            max_target=EASY_TARGET, nominal_hashrate=largest, version_rolling_allowed=True,
            rollable_extranonce_size=20, share_batch_size=2, expected_share_per_minute=1.0,
            pool_tag_string="test", max_past_jobs=None,
        )

        # an extended job hands out the merkle path of its template
        pathed = extended()
        pathed_template = _template(future=True)
        pathed_template.merkle_path = [b"\x11" * 32, b"\x22" * 32]
        pathed.on_new_template(pathed_template, _outputs())
        pathed.on_set_new_prev_hash(_set_new_prev_hash())
        if pathed.get_active_job().get_merkle_path() != [b"\x11" * 32, b"\x22" * 32]:
            raise Exception("an extended job does not hand out the merkle path of its template")

        # an expected share rate that is not one is refused when the channel is opened
        for rate in (math.nan, math.inf, 0.0, -1.0):
            _expect(
                Sv2ServerExtendedChannelError.OpenChannelInvalidNominalHashrate,
                lambda: Sv2ExtendedChannelServer(
                    channel_id=1,
                    user_identity="test",
                    extranonce_prefix=extended_allocator.allocate_extended(min_rollable_size=20),
                    max_target=EASY_TARGET,
                    nominal_hashrate=1.0,
                    version_rolling_allowed=True,
                    rollable_extranonce_size=20,
                    share_batch_size=2,
                    expected_share_per_minute=rate,
                    pool_tag_string="test",
                    max_past_jobs=None,
                ),
                f"extended channel with an expected share rate of {rate}",
                error_code="invalid-nominal-hashrate",
            )
            _expect(
                Sv2ServerStandardChannelError.OpenChannelInvalidNominalHashrate,
                lambda: Sv2StandardChannelServer(
                    channel_id=2,
                    user_identity="test",
                    extranonce_prefix=standard_allocator.allocate_standard(),
                    max_target=EASY_TARGET,
                    nominal_hashrate=1.0,
                    share_batch_size=2,
                    expected_share_per_minute=rate,
                    pool_tag_string="test",
                    max_past_jobs=None,
                ),
                f"standard channel with an expected share rate of {rate}",
                error_code="invalid-nominal-hashrate",
            )

        # the coinbase of a block found on a standard channel carries the prefix of its job,
        # also after the channel was given a prefix of another length
        allocator_8 = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xFF", total_extranonce_len=8, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        allocator_12 = Sv2ExtranonceAllocator(
            local_prefix_bytes=b"\xEE", total_extranonce_len=12, max_channels=256, random_len=0,
            seed=os.urandom(16)
        )
        rotated = Sv2StandardChannelServer(
            channel_id=2,
            user_identity="test",
            extranonce_prefix=allocator_8.allocate_standard(),
            max_target=EASY_TARGET,
            nominal_hashrate=1.0,
            share_batch_size=2,
            expected_share_per_minute=1.0,
            pool_tag_string="test",
            max_past_jobs=None,
        )
        rotated.on_new_template(_template(future=True), _outputs())
        rotated.on_set_new_prev_hash(_set_new_prev_hash(PREV_HASH, EASY_NBITS))
        rotated_job_id = rotated.get_active_job().get_job_id()
        job_prefix = rotated.get_extranonce_prefix()
        rotated.set_extranonce_prefix(allocator_12.allocate_standard())
        channel_prefix = rotated.get_extranonce_prefix()
        if len(job_prefix) != 8 or len(channel_prefix) != 12:
            raise Exception("the standard channel was not given a prefix of another length")
        # the prefix the channel left stays allocated while a job that uses it accepts shares
        if allocator_8.allocated_count() != 1:
            raise Exception("the prefix of a live job was released when the channel left it")
        found = None
        for n in range(200):
            try:
                result = rotated.validate_share(
                    SubmitSharesStandard(
                        channel_id=2, sequence_number=n, job_id=rotated_job_id, nonce=n, ntime=NTIME, version=VERSION
                    )
                )
            except Sv2ServerStandardChannelError.ShareValidationFailed:
                continue
            if isinstance(result, ShareValidationResult.BLOCK_FOUND):
                found = result
                break
        if found is None:
            raise Exception("no block out of 200 nonces on the standard channel")
        if bytes([8]) + job_prefix not in found.coinbase or channel_prefix in found.coinbase:
            raise Exception("the coinbase of a found block does not carry the prefix of its job")

        # the channel tells whether it remembers a share
        rotated_accounting = rotated.get_share_accounting()
        if not rotated_accounting.is_share_seen(found.share_hash):
            raise Exception("the channel does not remember the share it accepted")
        if rotated_accounting.is_share_seen(b"\x00" * 32) or rotated_accounting.is_share_seen(b"short"):
            raise Exception("the channel remembers a share it was not given")
        # once that job is stale its prefix is released, and stays reserved like the one of
        # a closed channel
        rotated.on_set_new_prev_hash(_set_new_prev_hash(OTHER_PREV_HASH, EASY_NBITS))
        if allocator_8.allocated_count() != 0 or allocator_8.reserved_count() != 1:
            raise Exception("the prefix of a stale job was not released into its reservation")

        print("✓ Share validation test passed")
        return True

    except Exception as e:
        print(f"✗ Share validation test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_share_validation()
    exit(0 if success else 1)
