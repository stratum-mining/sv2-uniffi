"""
Client channel tests for sv2-uniffi.

The jobs come from server channels, so what a client channel validates is checked against what
the server channel that sent the job accepts.
"""

import os
import traceback

from test_server_channels import NBITS, NTIME, PREV_HASH, _expect, _outputs, _template
from test_share_validation import EASY_NBITS, EASY_TARGET, OTHER_PREV_HASH, VERSION, _set_new_prev_hash

# no hash meets it
HARD_TARGET = b"\x01" + (b"\x00" * 31)
TWO_HOURS = 2 * 60 * 60


def test_client_channels():
    """Test the extended, standard and group channels of a mining client."""
    try:
        from sv2 import (
            NewExtendedMiningJob,
            NewMiningJob,
            SetCustomMiningJob,
            SetCustomMiningJobSuccess,
            SetNewPrevHashMining,
            ShareValidationError,
            ShareValidationResult,
            SubmitSharesExtended,
            SubmitSharesStandard,
            Sv2ChainTip,
            Sv2ClientExtendedChannelError,
            Sv2ClientGroupChannelError,
            Sv2ClientShareValidationError,
            Sv2ClientShareValidationResult,
            Sv2ClientStandardChannelError,
            Sv2ExtendedChannelClient,
            Sv2ExtendedChannelServer,
            Sv2ExtranonceAllocator,
            Sv2ExtranonceAllocatorError,
            Sv2ExtranoncePrefix,
            Sv2GroupChannelClient,
            Sv2GroupChannelServer,
            Sv2ServerExtendedChannelError,
            Sv2ServerStandardChannelError,
            Sv2StandardChannelClient,
            Sv2StandardChannelServer,
            Sv2StripBip141Error,
        )

        def allocator(total_extranonce_len):
            return Sv2ExtranonceAllocator(
                local_prefix_bytes=b"\xFF", total_extranonce_len=total_extranonce_len, max_channels=256,
                random_len=0, seed=os.urandom(16)
            )

        extended_allocator = allocator(22)
        standard_allocator = allocator(22)

        def extended_server():
            server = Sv2ExtendedChannelServer(
                channel_id=1,
                user_identity="test",
                extranonce_prefix=extended_allocator.allocate_extended(min_rollable_size=20),
                max_target=EASY_TARGET,
                nominal_hashrate=1.0,
                version_rolling_allowed=True,
                rollable_extranonce_size=20,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string="test",
                max_past_jobs=None,
            )
            server.set_target(EASY_TARGET)
            return server

        def standard_server():
            server = Sv2StandardChannelServer(
                channel_id=2,
                user_identity="test",
                extranonce_prefix=standard_allocator.allocate_standard(),
                max_target=EASY_TARGET,
                nominal_hashrate=1.0,
                share_batch_size=2,
                expected_share_per_minute=1.0,
                pool_tag_string="test",
                max_past_jobs=None,
            )
            server.set_target(EASY_TARGET)
            return server

        def extended_client(prefix, target=EASY_TARGET, version_rolling=True, rollable=20, max_past_jobs=None):
            return Sv2ExtendedChannelClient(
                channel_id=1,
                user_identity="miner",
                extranonce_prefix=Sv2ExtranoncePrefix.from_wire(prefix),
                target=target,
                nominal_hashrate=1.0,
                version_rolling=version_rolling,
                rollable_extranonce_size=rollable,
                max_past_jobs=max_past_jobs,
            )

        def standard_client(prefix, target=EASY_TARGET, max_past_jobs=None):
            return Sv2StandardChannelClient(
                channel_id=2,
                user_identity="miner",
                extranonce_prefix=Sv2ExtranoncePrefix.from_wire(prefix),
                target=target,
                nominal_hashrate=1.0,
                max_past_jobs=max_past_jobs,
            )

        def prev_hash_mining(channel_id, job_id, prev_hash=PREV_HASH, nbits=NBITS, ntime_start=NTIME):
            return SetNewPrevHashMining(
                channel_id=channel_id, job_id=job_id, prev_hash=prev_hash, ntime_start=ntime_start, nbits=nbits
            )

        def tip(prev_hash=PREV_HASH, nbits=NBITS, ntime_start=NTIME):
            return Sv2ChainTip(prev_hash=prev_hash, nbits=nbits, ntime_start=ntime_start)

        def extended_job(job_id, ntime_start, like):
            # a job of another id with the coinbase of `like`
            return NewExtendedMiningJob(
                channel_id=like.channel_id,
                job_id=job_id,
                ntime_start=ntime_start,
                version=like.version,
                version_rolling_allowed=like.version_rolling_allowed,
                merkle_path=like.merkle_path,
                coinbase_tx_prefix=like.coinbase_tx_prefix,
                coinbase_tx_suffix=like.coinbase_tx_suffix,
            )

        def standard_job(job_id, ntime_start, like):
            return NewMiningJob(
                channel_id=like.channel_id,
                job_id=job_id,
                ntime_start=ntime_start,
                version=like.version,
                merkle_root=like.merkle_root,
            )

        def extended_share(job_id, nonce, ntime=NTIME, version=VERSION, extranonce=b"\x00" * 20):
            return SubmitSharesExtended(
                channel_id=1, sequence_number=nonce, job_id=job_id, nonce=nonce, ntime=ntime, version=version,
                extranonce=extranonce,
            )

        def standard_share(job_id, nonce, ntime=NTIME, version=VERSION):
            return SubmitSharesStandard(
                channel_id=2, sequence_number=nonce, job_id=job_id, nonce=nonce, ntime=ntime, version=version
            )

        def submit(channel, share):
            # the result of a validated share, or the reason of a refused one
            try:
                return channel.validate_share(share)
            except (
                Sv2ClientExtendedChannelError.ShareValidationFailed,
                Sv2ClientStandardChannelError.ShareValidationFailed,
            ) as e:
                return e.error

        def validated(result):
            return not isinstance(result, Sv2ClientShareValidationError)

        def refused_as(result, reason):
            return isinstance(result, Sv2ClientShareValidationError) and result == reason

        def refusal_code(channel, share):
            try:
                channel.validate_share(share)
            except (
                Sv2ClientExtendedChannelError.ShareValidationFailed,
                Sv2ClientStandardChannelError.ShareValidationFailed,
            ) as e:
                return e.error_code
            raise Exception("the share was not refused")

        # --- the prefix a client channel takes ---

        _expect(
            Sv2ExtranonceAllocatorError.ExceedsMaxLength,
            lambda: Sv2ExtranoncePrefix.from_wire(b"\x00" * 33),
            "wire prefix of 33 bytes",
        )
        wire = Sv2ExtranoncePrefix.from_wire(b"\x01\x02\x03")
        if wire.as_bytes() != b"\x01\x02\x03" or wire.len() != 3 or wire.upstream_prefix_len() != 3 or wire.is_empty():
            raise Exception("a wire prefix does not read back as given")
        # a server channel does not take it, and leaves it in the object
        _expect(
            Sv2ServerExtendedChannelError.FailedToConsumeExtranoncePrefix,
            lambda: Sv2ExtendedChannelServer(
                channel_id=1, user_identity="test", extranonce_prefix=wire, max_target=EASY_TARGET,
                nominal_hashrate=1.0, version_rolling_allowed=True, rollable_extranonce_size=20,
                share_batch_size=2, expected_share_per_minute=1.0, pool_tag_string="test", max_past_jobs=None,
            ),
            "server channel with a wire prefix",
        )
        if wire.as_bytes() != b"\x01\x02\x03":
            raise Exception("a server channel consumed a wire prefix it refused")
        Sv2StandardChannelClient(
            channel_id=2, user_identity="miner", extranonce_prefix=wire, target=EASY_TARGET, nominal_hashrate=1.0,
            max_past_jobs=None,
        )
        # the channel consumed it
        _expect(Sv2ExtranonceAllocatorError.PrefixAlreadyConsumed, wire.as_bytes, "wire prefix given to a channel")
        _expect(
            Sv2ClientStandardChannelError.FailedToConsumeExtranoncePrefix,
            lambda: Sv2StandardChannelClient(
                channel_id=2, user_identity="miner", extranonce_prefix=wire, target=EASY_TARGET,
                nominal_hashrate=1.0, max_past_jobs=None,
            ),
            "standard client channel with a consumed prefix",
        )

        # --- extended channel: what it is created with ---

        _expect(
            Sv2ClientExtendedChannelError.InvalidTarget,
            lambda: extended_client(b"\x01\x02", target=b"\x00" * 32),
            "extended client channel with a zero target",
        )
        _expect(
            Sv2ClientExtendedChannelError.BadTarget,
            lambda: extended_client(b"\x01\x02", target=b"\xff" * 31),
            "extended client channel with a target of 31 bytes",
        )
        # the prefix and the rollable extranonce have 32 bytes between them
        extended_client(b"\x01" * 12)
        _expect(
            Sv2ClientExtendedChannelError.NewExtranoncePrefixTooLarge,
            lambda: extended_client(b"\x01" * 13),
            "extended client channel with a full extranonce of 33 bytes",
        )

        server = extended_server()
        prefix = server.get_extranonce_prefix()
        client = extended_client(prefix)
        if (
            client.get_channel_id() != 1
            or client.get_user_identity() != "miner"
            or client.get_extranonce_prefix() != prefix
            or client.upstream_prefix_len() != len(prefix)
            or not client.is_version_rolling()
            or client.get_chain_tip() is not None
            or client.get_full_extranonce_size() != 22
            or client.get_rollable_extranonce_size() != 20
            or client.get_target() != EASY_TARGET
            or client.get_nominal_hashrate() != 1.0
            or client.get_active_job() is not None
            or client.get_future_jobs() != []
            or client.get_past_jobs() != []
            or client.get_stale_jobs() != []
        ):
            raise Exception("a new extended client channel does not read back as created")
        client.set_nominal_hashrate(2.0)
        if client.get_nominal_hashrate() != 2.0:
            raise Exception("the nominal hashrate was not set")

        # --- extended channel: a future job, activated by SetNewPrevHash ---

        server.on_new_template(_template(future=True), _outputs())
        job_id = server.get_future_job_id_from_template_id(1)
        future_message = server.get_future_job(job_id).get_job_message()
        client.on_new_extended_mining_job(future_message)
        kept = client.get_future_job(job_id)
        if (
            kept is None
            or client.get_future_jobs_count() != 1
            or kept.job_message.ntime_start is not None
            or kept.extranonce_prefix != prefix
            or kept.target != EASY_TARGET
            or client.get_active_job() is not None
        ):
            raise Exception("the future job is not kept as received")
        # a new target reaches the future jobs
        client.set_target(HARD_TARGET)
        if client.get_future_job(job_id).target != HARD_TARGET:
            raise Exception("the future job did not take the new target")
        _expect(Sv2ClientExtendedChannelError.InvalidTarget, lambda: client.set_target(b"\x00" * 32), "zero target")
        _expect(Sv2ClientExtendedChannelError.BadTarget, lambda: client.set_target(b"\x01"), "target of 1 byte")
        client.set_target(EASY_TARGET)

        _expect(
            Sv2ClientExtendedChannelError.JobIdNotFound,
            lambda: client.on_set_new_prev_hash(prev_hash_mining(1, job_id + 1)),
            "SetNewPrevHash for a job the channel does not keep",
        )
        if client.get_chain_tip() is not None or client.get_future_jobs_count() != 1:
            raise Exception("a refused SetNewPrevHash changed the channel")
        _expect(
            Sv2ClientExtendedChannelError.FailedToConvertMessage,
            lambda: client.on_set_new_prev_hash(prev_hash_mining(1, job_id, prev_hash=b"\x00" * 31)),
            "SetNewPrevHash with a prev_hash of 31 bytes",
        )

        server.on_set_new_prev_hash(_set_new_prev_hash())
        client.on_set_new_prev_hash(prev_hash_mining(1, job_id))
        active = client.get_active_job()
        chain_tip = client.get_chain_tip()
        if (
            active is None
            or active.job_message.job_id != job_id
            or active.job_message.ntime_start != NTIME
            or client.get_future_jobs_count() != 0
            or chain_tip.prev_hash != PREV_HASH
            or chain_tip.nbits != NBITS
            or chain_tip.ntime_start != NTIME
        ):
            raise Exception("SetNewPrevHash did not activate the future job")

        # --- extended channel: the shares it validates are the ones the server accepts ---

        agreed = 0
        for nonce in range(50):
            ours = submit(client, extended_share(job_id, nonce))
            try:
                theirs = server.validate_share(extended_share(job_id, nonce))
                if not isinstance(theirs, ShareValidationResult.VALID):
                    raise Exception("the server channel found a block at a difficulty no share meets")
            except Sv2ServerExtendedChannelError.ShareValidationFailed as e:
                if e.error != ShareValidationError.DOES_NOT_MEET_TARGET:
                    raise Exception(f"the server channel refused a share as {e.error}")
                theirs = None
            if validated(ours) != (theirs is not None):
                raise Exception("the client and the server channel disagree on a share")
            if validated(ours):
                if not isinstance(ours, Sv2ClientShareValidationResult.VALID) or ours.share_hash != theirs.share_hash:
                    raise Exception("the client and the server channel disagree on the hash of a share")
                agreed += 1
                seen = (nonce, ours.share_hash)
            elif not refused_as(ours, Sv2ClientShareValidationError.DOES_NOT_MEET_TARGET):
                raise Exception("a share that misses the target is not refused as such")
        if agreed == 0:
            raise Exception("no share out of 50 was validated")
        accounting = client.get_share_accounting()
        if (
            accounting.get_validated_shares() != agreed
            or accounting.get_validated_work_sum() <= 0
            or accounting.get_last_share_sequence_number() != seen[0]
            or not accounting.is_share_seen(seen[1])
            or accounting.is_share_seen(b"\x00" * 32)
            or accounting.is_share_seen(b"\x00")
            or accounting.get_best_diff() <= 0
            or accounting.get_blocks_found() != 0
            or accounting.get_acknowledged_shares() != 0
        ):
            raise Exception("the share accounting does not count the validated shares")

        # --- extended channel: what it refuses, and with which code ---

        good = extended_share(job_id, seen[0])
        if not refused_as(submit(client, good), Sv2ClientShareValidationError.DUPLICATE_SHARE):
            raise Exception("a share validated twice is not a duplicate")
        if refusal_code(client, good) != "duplicate-share":
            raise Exception("a duplicate share does not carry its error code")
        if not refused_as(submit(client, extended_share(job_id + 1, 0)), Sv2ClientShareValidationError.INVALID_JOB_ID):
            raise Exception("a share on an unknown job is not refused as such")
        if not refused_as(
            submit(client, extended_share(job_id, 0, extranonce=b"\x00" * 19)),
            Sv2ClientShareValidationError.BAD_EXTRANONCE_SIZE,
        ):
            raise Exception("a share with a short extranonce is not refused as such")
        # an extranonce longer than the 32 bytes the message holds does not reach the channel
        _expect(
            Sv2ClientExtendedChannelError.FailedToConvertMessage,
            lambda: client.validate_share(extended_share(job_id, 0, extranonce=b"\x00" * 33)),
            "share with an extranonce of 33 bytes",
        )
        if not refused_as(submit(client, extended_share(job_id, 0, ntime=NTIME - 1)), Sv2ClientShareValidationError.INVALID):
            raise Exception("a share below the job's ntime_start is not invalid")
        if not refused_as(
            submit(client, extended_share(job_id, 0, ntime=NTIME + TWO_HOURS + 1)), Sv2ClientShareValidationError.INVALID
        ):
            raise Exception("a share more than two hours past the job's ntime_start is not invalid")
        if not any(validated(submit(client, extended_share(job_id, n, ntime=NTIME + TWO_HOURS))) for n in range(200)):
            raise Exception("no share out of 200 was validated two hours past the job's ntime_start")
        # a bit BIP323 does not leave to the miner
        if refusal_code(client, extended_share(job_id, 0, version=VERSION | 1)) != "invalid-non-rollable-version-bit":
            raise Exception("a share that changes a version bit outside the mask does not carry its error code")
        # a bit it does
        if not any(validated(submit(client, extended_share(job_id, n, version=VERSION | 0x2000))) for n in range(200)):
            raise Exception("no share out of 200 was validated with a rolled version")
        if client.get_share_accounting().get_validated_shares() <= agreed:
            raise Exception("the refused shares aside, the validated ones were not counted")

        # --- extended channel: acknowledgements and rejections from the upstream ---

        client.on_share_acknowledgement(3, 30)
        client.on_share_acknowledgement(1, 10)
        client.on_share_rejection("stale-share")
        client.on_share_rejection("stale-share")
        client.on_share_rejection("not a code the crate knows")
        accounting = client.get_share_accounting()
        rejected = {r.error_code: r.count for r in accounting.get_rejected_shares()}
        if (
            accounting.get_acknowledged_shares() != 4
            or accounting.get_acknowledged_work_sum() != 40
            or accounting.get_rejected_shares_count() != 3
            or accounting.get_rejected_shares_error_count("stale-share") != 2
            or accounting.get_rejected_shares_error_count("unknown") != 1
            or accounting.get_rejected_shares_error_count("not a code the crate knows") != 0
            or rejected != {"stale-share": 2, "unknown": 1}
        ):
            raise Exception("the share accounting does not count what the upstream answered")

        # --- extended channel: active jobs, past jobs and stale jobs ---

        _expect(
            Sv2ClientExtendedChannelError.JobNtimeStartBelowChainTip,
            lambda: client.on_new_extended_mining_job(extended_job(50, NTIME - 1, future_message)),
            "active job below the chain tip's ntime_start",
        )
        if client.get_active_job().job_message.job_id != job_id:
            raise Exception("a refused job changed the channel")
        client.on_new_extended_mining_job(extended_job(50, NTIME, future_message))
        if (
            client.get_active_job().job_message.job_id != 50
            or client.get_past_job(job_id) is None
            or client.get_past_jobs_count() != 1
            or [job.job_message.job_id for job in client.get_past_jobs()] != [job_id]
        ):
            raise Exception("a new active job did not make the previous one a past job")
        # a past job still takes shares
        if not any(validated(submit(client, extended_share(job_id, n, version=VERSION | 0x4000))) for n in range(200)):
            raise Exception("no share out of 200 was validated on a past job")

        # a new target leaves the active job and the past jobs theirs
        client.set_target(HARD_TARGET)
        if client.get_active_job().target != EASY_TARGET or client.get_past_job(job_id).target != EASY_TARGET:
            raise Exception("a new target reached a job that is not a future one")
        client.set_target(EASY_TARGET)

        client.on_new_extended_mining_job(extended_job(51, None, future_message))
        client.on_set_new_prev_hash(prev_hash_mining(1, 51, prev_hash=OTHER_PREV_HASH))
        if (
            client.get_active_job().job_message.job_id != 51
            or client.get_past_jobs_count() != 0
            or client.get_stale_jobs_count() != 2
            or client.get_stale_job(job_id) is None
            or client.get_stale_job(50) is None
            or sorted(job.job_message.job_id for job in client.get_stale_jobs()) != sorted([job_id, 50])
        ):
            raise Exception("SetNewPrevHash did not make the active and past jobs stale")
        if not refused_as(submit(client, extended_share(50, 0)), Sv2ClientShareValidationError.STALE):
            raise Exception("a share on a stale job is not stale")
        if refusal_code(client, extended_share(50, 0)) != "stale-share":
            raise Exception("a stale share does not carry its error code")
        # an active job under the id of a stale one drops the stale one
        client.on_new_extended_mining_job(extended_job(50, NTIME, future_message))
        if client.get_stale_job(50) is not None or client.get_stale_jobs_count() != 1:
            raise Exception("a job installed under the id of a stale job did not drop it")

        # the channel returns to the prev_hash it left: the share validated there is a duplicate
        client.on_new_extended_mining_job(extended_job(job_id, None, future_message))
        client.on_set_new_prev_hash(prev_hash_mining(1, job_id))
        if not refused_as(submit(client, good), Sv2ClientShareValidationError.DUPLICATE_SHARE):
            raise Exception("a share validated on a prev_hash is not a duplicate when the channel returns to it")

        # --- extended channel: at most 16 future jobs, and max_past_jobs past jobs ---

        capped = extended_client(prefix, max_past_jobs=1)
        for i in range(17):
            capped.on_new_extended_mining_job(extended_job(100 + i, None, future_message))
        if (
            capped.get_future_jobs_count() != 16
            or capped.get_future_job(100) is not None
            or capped.get_future_job(116) is None
            or len(capped.get_future_jobs()) != 16
        ):
            raise Exception("the 17th future job did not drop the oldest")
        for i in range(3):
            capped.on_new_extended_mining_job(extended_job(200 + i, NTIME, future_message))
        if capped.get_past_jobs_count() != 1 or capped.get_past_job(201) is None or capped.get_past_job(200) is not None:
            raise Exception("a channel with max_past_jobs of 1 does not keep exactly the last past job")
        # an active job before any chain tip: its shares cannot be validated
        if not refused_as(submit(capped, extended_share(202, 0)), Sv2ClientShareValidationError.NO_CHAIN_TIP):
            raise Exception("a share on a channel without a chain tip is not refused as such")
        try:
            capped.validate_share(extended_share(202, 0))
            raise Exception("a share on a channel without a chain tip was validated")
        except Sv2ClientExtendedChannelError.ShareValidationFailed as e:
            if e.error_code is not None:
                raise Exception("NoChainTip carries an error code")

        # --- extended channel: the chain tip, set directly ---

        tipped = extended_client(prefix)
        _expect(
            Sv2ClientExtendedChannelError.BadChainTip,
            lambda: tipped.set_chain_tip(tip(prev_hash=b"\x00" * 31)),
            "chain tip with a prev_hash of 31 bytes",
        )
        _expect(
            Sv2ClientExtendedChannelError.BadChainTip,
            lambda: tipped.on_chain_tip_update(tip(prev_hash=b"\x00" * 31)),
            "chain tip update with a prev_hash of 31 bytes",
        )
        tipped.on_new_extended_mining_job(extended_job(1, NTIME, future_message))
        tipped.on_new_extended_mining_job(extended_job(2, None, future_message))
        # a first tip only initializes the channel, and the same tip again changes nothing
        tipped.set_chain_tip(tip())
        tipped.set_chain_tip(tip())
        if tipped.get_active_job() is None or tipped.get_future_jobs_count() != 1 or tipped.get_chain_tip().prev_hash != PREV_HASH:
            raise Exception("a first chain tip did more than initialize the channel")
        # another one drops the future jobs and makes the active job stale
        tipped.set_chain_tip(tip(prev_hash=OTHER_PREV_HASH))
        if tipped.get_active_job() is not None or tipped.get_future_jobs_count() != 0 or tipped.get_stale_job(1) is None:
            raise Exception("a different chain tip did not make the active job stale")
        if not refused_as(submit(tipped, extended_share(1, 0)), Sv2ClientShareValidationError.STALE):
            raise Exception("a share on a job a different chain tip made stale is not stale")
        tipped.on_new_extended_mining_job(extended_job(3, NTIME, future_message))
        tipped.on_chain_tip_update(tip())
        if tipped.get_active_job() is not None or tipped.get_stale_job(3) is None or tipped.get_chain_tip().prev_hash != PREV_HASH:
            raise Exception("a chain tip update did not make the active job stale")
        if not refused_as(submit(tipped, extended_share(3, 0)), Sv2ClientShareValidationError.STALE):
            raise Exception("a share on a job a chain tip update made stale is not stale")

        # --- extended channel: a block ---

        # the job target is one no hash meets, so every share validated here is a block that
        # misses it
        finder = extended_client(prefix, target=HARD_TARGET)
        finder.on_new_extended_mining_job(extended_job(1, None, future_message))
        finder.on_set_new_prev_hash(prev_hash_mining(1, 1, nbits=EASY_NBITS))
        blocks = [
            r for r in (submit(finder, extended_share(1, n)) for n in range(200))
            if isinstance(r, Sv2ClientShareValidationResult.BLOCK_FOUND)
        ]
        if not blocks or len(blocks[0].share_hash) != 32:
            raise Exception("no block out of 200 shares at the regtest difficulty")
        accounting = finder.get_share_accounting()
        if accounting.get_blocks_found() != len(blocks) or accounting.get_validated_shares() != len(blocks):
            raise Exception("the share accounting does not count the blocks found")
        # each is credited the network difficulty, which is 2^-31 for 0x207fffff
        if abs(accounting.get_validated_work_sum() * 2**31 - len(blocks)) > 0.5:
            raise Exception(f"blocks were not credited the network difficulty: {accounting.get_validated_work_sum()}")

        # --- extended channel: the validated shares it remembers ---

        # the channel remembers 4096 of them: one more drops the oldest, which is then validated
        # again instead of refused as a duplicate
        forgetful = extended_client(prefix)
        forgetful.on_new_extended_mining_job(extended_job(1, None, future_message))
        forgetful.on_set_new_prev_hash(prev_hash_mining(1, 1))
        first = None
        remembered = 0
        for nonce in range(30_000):
            result = submit(forgetful, extended_share(1, nonce))
            if validated(result):
                remembered += 1
                if first is None:
                    first = (nonce, result.share_hash)
                if remembered == 4096:
                    if not forgetful.get_share_accounting().is_share_seen(first[1]):
                        raise Exception("the first of 4096 validated shares is not remembered")
                    if not refused_as(submit(forgetful, extended_share(1, first[0])), Sv2ClientShareValidationError.DUPLICATE_SHARE):
                        raise Exception("the first of 4096 validated shares is not a duplicate")
                if remembered == 4097:
                    break
        if remembered != 4097 or forgetful.get_share_accounting().is_share_seen(first[1]):
            raise Exception("the 4097th validated share did not drop the oldest")
        if not validated(submit(forgetful, extended_share(1, first[0]))):
            raise Exception("a share the channel no longer remembers was not validated again")
        if forgetful.get_share_accounting().get_validated_shares() != 4098:
            raise Exception("a share validated again was not counted again")

        # --- extended channel: a job that does not allow version rolling ---

        fixed = extended_client(prefix, version_rolling=False)
        fixed.on_new_extended_mining_job(
            NewExtendedMiningJob(
                channel_id=1, job_id=1, ntime_start=None, version=VERSION, version_rolling_allowed=False,
                merkle_path=future_message.merkle_path, coinbase_tx_prefix=future_message.coinbase_tx_prefix,
                coinbase_tx_suffix=future_message.coinbase_tx_suffix,
            )
        )
        fixed.on_set_new_prev_hash(prev_hash_mining(1, 1))
        if fixed.is_version_rolling() or fixed.get_active_job().job_message.version_rolling_allowed:
            raise Exception("the job does not read back as one that forbids version rolling")
        if not refused_as(
            submit(fixed, extended_share(1, 0, version=VERSION | 0x2000)),
            Sv2ClientShareValidationError.VERSION_ROLLING_NOT_ALLOWED,
        ):
            raise Exception("a rolled version on a job that forbids it is not refused as such")
        # the job decides, not the channel: a job that allows rolling on this channel takes it
        fixed.on_new_extended_mining_job(extended_job(2, NTIME, future_message))
        if not any(validated(submit(fixed, extended_share(2, n, version=VERSION | 0x2000))) for n in range(200)):
            raise Exception("no share out of 200 was validated with a rolled version on a job that allows it")

        # --- extended channel: coinbases it cannot use ---

        def with_coinbase(coinbase_tx_prefix, coinbase_tx_suffix=b"\x00" * 4):
            return NewExtendedMiningJob(
                channel_id=1, job_id=9, ntime_start=NTIME, version=VERSION, version_rolling_allowed=True,
                merkle_path=[], coinbase_tx_prefix=coinbase_tx_prefix, coinbase_tx_suffix=coinbase_tx_suffix,
            )

        broken = extended_client(prefix)
        broken.set_chain_tip(tip())
        for coinbase_tx_prefix, reason in [
            (b"\x02\x00\x00", Sv2StripBip141Error.FailedToDeserializeCoinbaseInputs),
            (b"\x02\x00\x00\x00\x00\x02\x01", Sv2StripBip141Error.UnsupportedBip141Flag),
            (b"\x02\x00\x00\x00\x00\x01\x02", Sv2StripBip141Error.UnexpectedInputCount),
        ]:
            try:
                broken.on_new_extended_mining_job(with_coinbase(coinbase_tx_prefix))
                raise Exception("a coinbase that cannot be stripped was accepted")
            except Sv2ClientExtendedChannelError.FailedToTryToStripBip141 as e:
                if not isinstance(e.error, reason):
                    raise Exception(f"a coinbase that cannot be stripped was refused as {e.error}")
                if isinstance(e.error, Sv2StripBip141Error.UnsupportedBip141Flag) and e.error.flag != 2:
                    raise Exception("the refusal of a BIP141 flag does not carry the flag")
        try:
            broken.on_new_extended_mining_job(with_coinbase(b"\x02\x00\x00\x00\x00\x01\x01", b"\x00" * 3))
            raise Exception("a coinbase with a suffix of 3 bytes was accepted")
        except Sv2ClientExtendedChannelError.FailedToTryToStripBip141 as e:
            if not isinstance(e.error, Sv2StripBip141Error.FailedToDeserializeCoinbaseLockTime):
                raise Exception(f"a coinbase with a suffix of 3 bytes was refused as {e.error}")
        if broken.get_active_job() is not None:
            raise Exception("a refused job changed the channel")
        # bytes without the BIP141 marker are kept as they are, and no share on them is valid
        broken.on_new_extended_mining_job(with_coinbase(b"\x02\x00\x00\x00\x01\x00\x00"))
        if not refused_as(submit(broken, extended_share(9, 0)), Sv2ClientShareValidationError.INVALID):
            raise Exception("a share on a job whose coinbase is not a transaction is not invalid")
        if refusal_code(broken, extended_share(9, 0)) != "invalid-share":
            raise Exception("an invalid share does not carry its error code")

        # --- extended channel: its extranonce prefix ---

        rotated = extended_client(prefix)
        rotated.on_new_extended_mining_job(extended_job(1, None, future_message))
        rotated.set_extranonce_prefix(Sv2ExtranoncePrefix.from_wire(b"\x0a\x0b"))
        rotated.on_new_extended_mining_job(extended_job(2, None, future_message))
        if (
            rotated.get_extranonce_prefix() != b"\x0a\x0b"
            or rotated.get_future_job(1).extranonce_prefix != prefix
            or rotated.get_future_job(2).extranonce_prefix != b"\x0a\x0b"
        ):
            raise Exception("a new prefix did not apply to the jobs received after it only")
        too_long = Sv2ExtranoncePrefix.from_wire(b"\x01" * 13)
        _expect(
            Sv2ClientExtendedChannelError.NewExtranoncePrefixTooLarge,
            lambda: rotated.set_extranonce_prefix(too_long),
            "prefix that passes 32 bytes with the rollable size",
        )
        # a refused prefix is consumed all the same
        _expect(Sv2ExtranonceAllocatorError.PrefixAlreadyConsumed, too_long.as_bytes, "refused prefix")
        rotated.set_upstream_extranonce_prefix(b"\x0c" * 12)
        if rotated.get_extranonce_prefix() != b"\x0c" * 12 or rotated.upstream_prefix_len() != 12 or rotated.get_full_extranonce_size() != 32:
            raise Exception("the upstream prefix did not replace a wire prefix")
        _expect(
            Sv2ClientExtendedChannelError.NewExtranoncePrefixTooLarge,
            lambda: rotated.set_upstream_extranonce_prefix(b"\x0c" * 13),
            "upstream prefix that passes 32 bytes with the rollable size",
        )
        if rotated.get_extranonce_prefix() != b"\x0c" * 12:
            raise Exception("a refused upstream prefix changed the channel")

        # a prefix an allocator produced keeps its local bytes, and its slot while the channel lives
        proxy_allocator = Sv2ExtranonceAllocator.from_upstream_prefix(
            upstream_prefix_bytes=b"\xAA\xBB", local_prefix_bytes=b"\xCC", total_extranonce_len=12, max_channels=4,
            random_len=0, seed=os.urandom(16)
        )
        allocated = proxy_allocator.allocate_extended(min_rollable_size=4)
        local = allocated.as_bytes()[2:]
        proxied = Sv2ExtendedChannelClient(
            channel_id=1, user_identity="miner", extranonce_prefix=allocated, target=EASY_TARGET, nominal_hashrate=1.0,
            version_rolling=True, rollable_extranonce_size=4, max_past_jobs=None,
        )
        if proxied.upstream_prefix_len() != 2 or proxied.get_extranonce_prefix() != b"\xAA\xBB" + local:
            raise Exception("an allocated prefix does not read back from the client channel")
        proxied.set_upstream_extranonce_prefix(b"\x01\x02\x03")
        if proxied.upstream_prefix_len() != 3 or proxied.get_extranonce_prefix() != b"\x01\x02\x03" + local:
            raise Exception("the upstream prefix did not keep the locally allocated bytes")
        if proxy_allocator.allocated_count() != 1:
            raise Exception("the client channel does not hold its allocator slot")

        # a replaced prefix keeps its slot while a job received under it remains
        holder = Sv2ExtendedChannelClient(
            channel_id=1, user_identity="miner", extranonce_prefix=proxy_allocator.allocate_extended(min_rollable_size=4),
            target=EASY_TARGET, nominal_hashrate=1.0, version_rolling=True, rollable_extranonce_size=4, max_past_jobs=None,
        )
        holder.on_new_extended_mining_job(extended_job(1, None, future_message))
        holder.set_extranonce_prefix(Sv2ExtranoncePrefix.from_wire(b"\x01"))
        if proxy_allocator.allocated_count() != 2:
            raise Exception("a replaced prefix lost its slot while a job received under it remains")
        # a chain tip update drops the future job, and the slot with it
        holder.on_chain_tip_update(tip())
        if holder.get_future_jobs_count() != 0 or proxy_allocator.allocated_count() != 1:
            raise Exception("a replaced prefix kept its slot after its last job was dropped")

        # --- extended channel: a custom job, for a Job Declaration Client ---

        def custom_job(coinbase_prefix=b"\x00" * 2, channel_id=1, request_id=1, prev_hash=PREV_HASH):
            return SetCustomMiningJob(
                channel_id=channel_id,
                request_id=request_id,
                mining_job_token=b"",
                version=VERSION,
                prev_hash=prev_hash,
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

        def success(job_id, channel_id=1, request_id=1):
            return SetCustomMiningJobSuccess(channel_id=channel_id, request_id=request_id, job_id=job_id)

        declarator = extended_client(prefix, version_rolling=False)
        _expect(
            Sv2ClientExtendedChannelError.NoChainTip,
            lambda: declarator.on_set_custom_mining_job_success(custom_job(), success(77)),
            "custom job on a channel without a chain tip",
        )
        declarator.set_chain_tip(tip())
        _expect(
            Sv2ClientExtendedChannelError.ChannelIdMismatch,
            lambda: declarator.on_set_custom_mining_job_success(custom_job(), success(77, channel_id=2)),
            "custom job answered for another channel",
        )
        _expect(
            Sv2ClientExtendedChannelError.ChannelIdMismatch,
            lambda: declarator.on_set_custom_mining_job_success(custom_job(channel_id=2), success(77, channel_id=2)),
            "custom job of another channel",
        )
        _expect(
            Sv2ClientExtendedChannelError.RequestIdMismatch,
            lambda: declarator.on_set_custom_mining_job_success(custom_job(), success(77, request_id=2)),
            "custom job answered for another request",
        )
        _expect(
            Sv2ClientExtendedChannelError.ChainTipMismatch,
            lambda: declarator.on_set_custom_mining_job_success(custom_job(prev_hash=OTHER_PREV_HASH), success(77)),
            "custom job of another chain tip",
        )
        # the coinbase prefix and the full extranonce have 100 bytes between them
        _expect(
            Sv2ClientExtendedChannelError.ScriptSigSizeTooLarge,
            lambda: declarator.on_set_custom_mining_job_success(custom_job(b"\x00" * 79), success(77)),
            "custom job with a coinbase prefix one byte past the scriptSig",
        )
        # coinbase outputs that are not a list of outputs
        garbled = custom_job()
        garbled.coinbase_tx_outputs = b"\x05\x00"
        _expect(
            Sv2ClientExtendedChannelError.FailedToDeserializeCoinbaseOutputs,
            lambda: declarator.on_set_custom_mining_job_success(garbled, success(77)),
            "custom job whose coinbase outputs do not deserialize",
        )
        if declarator.get_active_job() is not None:
            raise Exception("a refused custom job changed the channel")
        declarator.on_set_custom_mining_job_success(custom_job(b"\x00" * 78), success(76))
        declarator.on_set_custom_mining_job_success(custom_job(), success(77))
        declared = declarator.get_active_job()
        if (
            declared.job_message.job_id != 77
            or declared.job_message.ntime_start != NTIME
            or declared.job_message.version_rolling_allowed
            or declarator.get_past_job(76) is None
        ):
            raise Exception("the custom job is not the active job under the id the upstream gave it")
        if not any(validated(submit(declarator, extended_share(77, n))) for n in range(200)):
            raise Exception("no share out of 200 was validated on a custom job")
        # the job advertises the channel's version rolling, which this channel was opened without
        if not refused_as(
            submit(declarator, extended_share(77, 0, version=VERSION | 0x2000)),
            Sv2ClientShareValidationError.VERSION_ROLLING_NOT_ALLOWED,
        ):
            raise Exception("a rolled version on a custom job of a channel without version rolling is not refused")

        # --- standard channel ---

        _expect(
            Sv2ClientStandardChannelError.InvalidTarget,
            lambda: standard_client(b"\x01", target=b"\x00" * 32),
            "standard client channel with a zero target",
        )
        _expect(
            Sv2ClientStandardChannelError.BadTarget,
            lambda: standard_client(b"\x01", target=b"\xff" * 33),
            "standard client channel with a target of 33 bytes",
        )

        std_server = standard_server()
        std_prefix = std_server.get_extranonce_prefix()
        std_client = standard_client(std_prefix)
        if (
            std_client.get_channel_id() != 2
            or std_client.get_user_identity() != "miner"
            or std_client.get_extranonce_prefix() != std_prefix
            or std_client.upstream_prefix_len() != len(std_prefix)
            or std_client.get_chain_tip() is not None
            or std_client.get_target() != EASY_TARGET
            or std_client.get_nominal_hashrate() != 1.0
            or std_client.get_active_job() is not None
            or std_client.get_future_jobs() != []
            or std_client.get_past_jobs() != []
            or std_client.get_stale_jobs() != []
        ):
            raise Exception("a new standard client channel does not read back as created")

        std_server.on_new_template(_template(future=True), _outputs())
        std_job_id = std_server.get_future_job_id_from_template_id(1)
        std_message = std_server.get_future_job(std_job_id).get_job_message()
        std_client.on_new_mining_job(std_message)
        kept = std_client.get_future_job(std_job_id)
        if (
            kept is None
            or std_client.get_future_jobs_count() != 1
            or kept.job_message.merkle_root != std_message.merkle_root
            or kept.extranonce_prefix != std_prefix
            or kept.target != EASY_TARGET
        ):
            raise Exception("the standard future job is not kept as received")
        std_client.set_target(HARD_TARGET)
        if std_client.get_future_job(std_job_id).target != HARD_TARGET:
            raise Exception("the standard future job did not take the new target")
        _expect(Sv2ClientStandardChannelError.InvalidTarget, lambda: std_client.set_target(b"\x00" * 32), "zero target")
        std_client.set_target(EASY_TARGET)
        _expect(
            Sv2ClientStandardChannelError.JobIdNotFound,
            lambda: std_client.on_set_new_prev_hash(prev_hash_mining(2, std_job_id + 1)),
            "SetNewPrevHash for a job the standard channel does not keep",
        )
        _expect(
            Sv2ClientStandardChannelError.FailedToConvertMessage,
            lambda: std_client.on_new_mining_job(
                NewMiningJob(channel_id=2, job_id=1, ntime_start=None, version=VERSION, merkle_root=b"\x00" * 31)
            ),
            "NewMiningJob with a merkle root of 31 bytes",
        )
        std_server.on_set_new_prev_hash(_set_new_prev_hash())
        std_client.on_set_new_prev_hash(prev_hash_mining(2, std_job_id))
        if (
            std_client.get_active_job().job_message.job_id != std_job_id
            or std_client.get_active_job().job_message.ntime_start != NTIME
            or std_client.get_chain_tip().prev_hash != PREV_HASH
        ):
            raise Exception("SetNewPrevHash did not activate the standard future job")

        agreed = 0
        for nonce in range(50):
            ours = submit(std_client, standard_share(std_job_id, nonce))
            try:
                theirs = std_server.validate_share(standard_share(std_job_id, nonce))
                if not isinstance(theirs, ShareValidationResult.VALID):
                    raise Exception("the standard server channel found a block at a difficulty no share meets")
            except Sv2ServerStandardChannelError.ShareValidationFailed as e:
                if e.error != ShareValidationError.DOES_NOT_MEET_TARGET:
                    raise Exception(f"the standard server channel refused a share as {e.error}")
                theirs = None
            if validated(ours) != (theirs is not None):
                raise Exception("the standard client and server channels disagree on a share")
            if validated(ours):
                if not isinstance(ours, Sv2ClientShareValidationResult.VALID) or ours.share_hash != theirs.share_hash:
                    raise Exception("the standard client and server channels disagree on the hash of a share")
                agreed += 1
                seen = nonce
            elif not refused_as(ours, Sv2ClientShareValidationError.DOES_NOT_MEET_TARGET):
                raise Exception("a standard share that misses the target is not refused as such")
        if agreed == 0:
            raise Exception("no standard share out of 50 was validated")
        if not refused_as(submit(std_client, standard_share(std_job_id, seen)), Sv2ClientShareValidationError.DUPLICATE_SHARE):
            raise Exception("a standard share validated twice is not a duplicate")
        if not refused_as(submit(std_client, standard_share(std_job_id + 1, 0)), Sv2ClientShareValidationError.INVALID_JOB_ID):
            raise Exception("a standard share on an unknown job is not refused as such")
        if not refused_as(submit(std_client, standard_share(std_job_id, 0, ntime=NTIME - 1)), Sv2ClientShareValidationError.INVALID):
            raise Exception("a standard share below the job's ntime_start is not invalid")
        if not refused_as(
            submit(std_client, standard_share(std_job_id, 0, ntime=NTIME + TWO_HOURS + 1)), Sv2ClientShareValidationError.INVALID
        ):
            raise Exception("a standard share more than two hours past the job's ntime_start is not invalid")
        if refusal_code(std_client, standard_share(std_job_id, 0, version=VERSION | 1)) != "invalid-non-rollable-version-bit":
            raise Exception("a standard share that changes a version bit outside the mask does not carry its error code")
        if not any(validated(submit(std_client, standard_share(std_job_id, n, version=VERSION | 0x2000))) for n in range(200)):
            raise Exception("no standard share out of 200 was validated with a rolled version")

        std_client.on_share_acknowledgement(2, 20)
        std_client.on_share_rejection("invalid-job-id")
        std_client.on_share_rejection("whatever")
        accounting = std_client.get_share_accounting()
        if (
            accounting.get_validated_shares() <= agreed
            or accounting.get_acknowledged_shares() != 2
            or accounting.get_acknowledged_work_sum() != 20
            or accounting.get_rejected_shares_count() != 2
            or accounting.get_rejected_shares_error_count("invalid-job-id") != 1
            or accounting.get_rejected_shares_error_count("unknown") != 1
        ):
            raise Exception("the standard share accounting does not count what happened")

        _expect(
            Sv2ClientStandardChannelError.JobNtimeStartBelowChainTip,
            lambda: std_client.on_new_mining_job(standard_job(50, NTIME - 1, std_message)),
            "standard active job below the chain tip's ntime_start",
        )
        std_client.on_new_mining_job(standard_job(50, NTIME, std_message))
        if (
            std_client.get_active_job().job_message.job_id != 50
            or std_client.get_past_job(std_job_id) is None
            or std_client.get_past_jobs_count() != 1
            or [job.job_message.job_id for job in std_client.get_past_jobs()] != [std_job_id]
        ):
            raise Exception("a new standard active job did not make the previous one a past job")
        std_client.on_new_mining_job(standard_job(51, None, std_message))
        std_client.on_set_new_prev_hash(prev_hash_mining(2, 51, prev_hash=OTHER_PREV_HASH))
        if (
            std_client.get_stale_jobs_count() != 2
            or std_client.get_stale_job(50) is None
            or sorted(job.job_message.job_id for job in std_client.get_stale_jobs()) != sorted([std_job_id, 50])
            or std_client.get_past_jobs_count() != 0
        ):
            raise Exception("SetNewPrevHash did not make the standard active and past jobs stale")
        if not refused_as(submit(std_client, standard_share(50, 0)), Sv2ClientShareValidationError.STALE):
            raise Exception("a standard share on a stale job is not stale")

        std_capped = standard_client(std_prefix, max_past_jobs=1)
        for i in range(17):
            std_capped.on_new_mining_job(standard_job(100 + i, None, std_message))
        if std_capped.get_future_jobs_count() != 16 or std_capped.get_future_job(100) is not None or len(std_capped.get_future_jobs()) != 16:
            raise Exception("the 17th standard future job did not drop the oldest")
        for i in range(3):
            std_capped.on_new_mining_job(standard_job(200 + i, NTIME, std_message))
        if std_capped.get_past_jobs_count() != 1 or std_capped.get_past_job(201) is None:
            raise Exception("a standard channel with max_past_jobs of 1 does not keep exactly the last past job")
        if not refused_as(submit(std_capped, standard_share(202, 0)), Sv2ClientShareValidationError.NO_CHAIN_TIP):
            raise Exception("a standard share on a channel without a chain tip is not refused as such")
        _expect(
            Sv2ClientStandardChannelError.BadChainTip,
            lambda: std_capped.set_chain_tip(tip(prev_hash=b"\x00" * 33)),
            "standard chain tip with a prev_hash of 33 bytes",
        )
        std_capped.set_chain_tip(tip())
        std_capped.set_chain_tip(tip(prev_hash=OTHER_PREV_HASH))
        if std_capped.get_active_job() is not None or std_capped.get_stale_job(202) is None or std_capped.get_future_jobs_count() != 0:
            raise Exception("a different chain tip did not make the standard active job stale")
        if not refused_as(submit(std_capped, standard_share(202, 0)), Sv2ClientShareValidationError.STALE):
            raise Exception("a standard share on a job a different chain tip made stale is not stale")

        std_finder = standard_client(std_prefix)
        std_finder.on_new_mining_job(standard_job(1, None, std_message))
        std_finder.on_set_new_prev_hash(prev_hash_mining(2, 1, nbits=EASY_NBITS))
        if not any(
            isinstance(submit(std_finder, standard_share(1, n)), Sv2ClientShareValidationResult.BLOCK_FOUND)
            for n in range(200)
        ):
            raise Exception("no standard block out of 200 shares at the regtest difficulty")
        if std_finder.get_share_accounting().get_blocks_found() == 0:
            raise Exception("the standard share accounting does not count the blocks found")

        std_rotated = standard_client(b"\x01\x02")
        std_rotated.on_new_mining_job(standard_job(1, None, std_message))
        std_rotated.set_extranonce_prefix(Sv2ExtranoncePrefix.from_wire(b"\x03\x04\x05"))
        std_rotated.on_new_mining_job(standard_job(2, None, std_message))
        if std_rotated.get_future_job(1).extranonce_prefix != b"\x01\x02" or std_rotated.get_future_job(2).extranonce_prefix != b"\x03\x04\x05":
            raise Exception("a new standard prefix did not apply to the jobs received after it only")
        std_rotated.set_upstream_extranonce_prefix(b"\x06" * 32)
        if std_rotated.get_extranonce_prefix() != b"\x06" * 32 or std_rotated.upstream_prefix_len() != 32:
            raise Exception("the upstream prefix did not replace a standard wire prefix")
        _expect(
            Sv2ClientStandardChannelError.NewExtranoncePrefixTooLarge,
            lambda: std_rotated.set_upstream_extranonce_prefix(b"\x06" * 33),
            "standard upstream prefix of 33 bytes",
        )

        # --- standard channel: a job of the group it belongs to ---

        group_server = Sv2GroupChannelServer(
            group_channel_id=10, full_extranonce_size=22, version_rolling_allowed=True, pool_tag_string="test"
        )
        group_server.on_new_template(_template(future=True), _outputs())
        group_job_id = group_server.get_future_job_id_from_template_id(1)
        group_message = group_server.get_future_job(group_job_id).get_job_message()
        # the server channel of the same prefix derives the same merkle root from the group's job
        member_server = standard_server()
        member_server.on_group_channel_job(group_server.get_future_job(group_job_id))
        member = standard_client(member_server.get_extranonce_prefix())
        member.on_new_group_channel_job(group_message)
        imported = member.get_future_job(group_job_id)
        if (
            imported is None
            or imported.job_message.channel_id != 2
            or imported.job_message.merkle_root != member_server.get_future_job(group_job_id).get_job_message().merkle_root
        ):
            raise Exception("the group's job did not become the standard job the server channel has")
        member.set_chain_tip(tip())
        _expect(
            Sv2ClientStandardChannelError.JobNtimeStartBelowChainTip,
            lambda: member.on_new_group_channel_job(extended_job(60, NTIME - 1, group_message)),
            "group job below the chain tip's ntime_start",
        )
        _expect(
            Sv2ClientStandardChannelError.InvalidCoinbase,
            lambda: member.on_new_group_channel_job(with_coinbase(b"\x02\x00\x00\x00\x01\x00\x00")),
            "group job whose coinbase is not a transaction",
        )
        if member.get_active_job() is not None or member.get_future_jobs_count() != 1:
            raise Exception("a refused group job changed the standard channel")

        # --- group channel ---

        group = Sv2GroupChannelClient(group_channel_id=10)
        if (
            group.get_group_channel_id() != 10
            or not group.is_empty()
            or group.get_channel_ids() != []
            or group.get_channel_ids_count() != 0
            or group.get_full_extranonce_size() is not None
            or group.get_active_job() is not None
            or group.get_future_jobs() != []
        ):
            raise Exception("a new group client channel does not read back as created")
        group.add_channel_id(1, 22)
        group.add_channel_id(2, 22)
        _expect(
            Sv2ClientGroupChannelError.FullExtranonceSizeMismatch,
            lambda: group.add_channel_id(3, 23),
            "channel of another full extranonce size",
        )
        if (
            sorted(group.get_channel_ids()) != [1, 2]
            or group.get_channel_ids_count() != 2
            or group.is_empty()
            or not group.has_channel_id(2)
            or group.has_channel_id(3)
            or group.get_full_extranonce_size() != 22
        ):
            raise Exception("the group does not hold the channels added to it")
        group.remove_channel_id(2)
        if group.has_channel_id(2) or group.get_channel_ids() != [1]:
            raise Exception("the channel was not removed from the group")
        # a new size keeps the channels and is the one a joining channel is checked against
        group.set_full_extranonce_size(23)
        group.add_channel_id(3, 23)
        _expect(
            Sv2ClientGroupChannelError.FullExtranonceSizeMismatch,
            lambda: group.add_channel_id(4, 22),
            "channel of the previous full extranonce size",
        )
        if group.get_full_extranonce_size() != 23 or sorted(group.get_channel_ids()) != [1, 3]:
            raise Exception("a new full extranonce size did not keep the channels")

        group.on_new_extended_mining_job(group_message)
        if (
            group.get_future_jobs_count() != 1
            or group.get_future_job(group_job_id) is None
            or group.get_future_job(group_job_id).coinbase_tx_prefix != group_message.coinbase_tx_prefix
            or [job.job_id for job in group.get_future_jobs()] != [group_job_id]
            or group.get_active_job() is not None
        ):
            raise Exception("the group does not keep its future job as received")
        _expect(
            Sv2ClientGroupChannelError.JobIdNotFound,
            lambda: group.on_set_new_prev_hash(prev_hash_mining(10, group_job_id + 1)),
            "SetNewPrevHash for a job the group does not keep",
        )
        _expect(
            Sv2ClientGroupChannelError.FailedToConvertMessage,
            lambda: group.on_set_new_prev_hash(prev_hash_mining(10, group_job_id, prev_hash=b"\x00" * 31)),
            "group SetNewPrevHash with a prev_hash of 31 bytes",
        )
        if group.get_future_jobs_count() != 1:
            raise Exception("a refused SetNewPrevHash changed the group")
        group.on_new_extended_mining_job(extended_job(group_job_id + 1, None, group_message))
        group.on_set_new_prev_hash(prev_hash_mining(10, group_job_id))
        if (
            group.get_active_job().job_id != group_job_id
            or group.get_active_job().ntime_start != NTIME
            or group.get_future_jobs_count() != 0
        ):
            raise Exception("SetNewPrevHash did not activate the group's future job")
        group.on_new_extended_mining_job(extended_job(70, NTIME, group_message))
        if group.get_active_job().job_id != 70:
            raise Exception("a job with an ntime_start is not the group's active job")
        for i in range(17):
            group.on_new_extended_mining_job(extended_job(100 + i, None, group_message))
        if group.get_future_jobs_count() != 16 or group.get_future_job(100) is not None or group.get_future_job(116) is None:
            raise Exception("the 17th future job of the group did not drop the oldest")

        print("✓ Client channels test passed")
        return True
    except Exception as e:
        print(f"✗ Client channels test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    test_client_channels()
