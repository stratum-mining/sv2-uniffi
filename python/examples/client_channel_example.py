"""
Example of how a Stratum v2 Mining Client keeps the state of an Extended Channel.

Please note that the context is highly over-simplified, and reading this example should not
replace a good understanding of the Sv2 protocol.

The client opens a channel, receives a future job and the SetNewPrevHash that activates it,
and validates its shares before it sends them upstream. The upstream is a server channel in
the same process here, so the example runs on its own: in a real client, the messages come
decoded from the connection.
"""

import os
from sv2 import (
    NewTemplate,
    SetNewPrevHashMining,
    SetNewPrevHashTemplateDistribution,
    SubmitSharesExtended,
    Sv2ClientExtendedChannelError,
    Sv2ClientShareValidationResult,
    Sv2ExtendedChannelClient,
    Sv2ExtendedChannelServer,
    Sv2ExtranonceAllocator,
    Sv2ExtranoncePrefix,
    TxOutput,
)

CHANNEL_ID = 1
ROLLABLE_EXTRANONCE_SIZE = 8
# a target half of all hashes meet, so the example finds shares at once
TARGET = (b"\xff" * 31) + b"\x7f"
PREV_HASH = bytes.fromhex("809F529E2C93330426149012CB31AB5A83D5E59F7D089EE41DCD9F4174010000")
NTIME = 1754401525
NBITS = 503543726
VERSION = 536870912


def upstream_channel():
    """The server side of the channel, with a future job."""
    allocator = Sv2ExtranonceAllocator(
        local_prefix_bytes=b"\x01",
        total_extranonce_len=12,
        max_channels=256,
        random_len=0,
        seed=os.urandom(16),
    )
    server = Sv2ExtendedChannelServer(
        channel_id=CHANNEL_ID,
        user_identity="miner",
        extranonce_prefix=allocator.allocate_extended(min_rollable_size=ROLLABLE_EXTRANONCE_SIZE),
        max_target=TARGET,
        nominal_hashrate=1.0,
        version_rolling_allowed=True,
        rollable_extranonce_size=ROLLABLE_EXTRANONCE_SIZE,
        share_batch_size=1,
        expected_share_per_minute=1.0,
        pool_tag_string="pool",
        max_past_jobs=None,
    )
    server.set_target(TARGET)
    server.on_new_template(
        NewTemplate(
            template_id=1,
            future_template=True,
            version=VERSION,
            coinbase_tx_version=2,
            coinbase_prefix=bytes.fromhex("022c0700"),
            coinbase_tx_input_sequence=4294967294,
            coinbase_tx_value_remaining=5000000000,
            coinbase_tx_outputs_count=1,
            coinbase_tx_outputs=bytes.fromhex(
                "0000000000000000266a24aa21a9ede2f61c3f71d1defd3fa999dfa36953755c690689799962b48bebd836974e8cf9"
            ),
            coinbase_tx_locktime=1835,
            merkle_path=[],
        ),
        [TxOutput(value=5000000000, script_pubkey=bytes.fromhex("0014ebe1b7dcc293ccaa0ee743a86f89df8258c208fc"))],
    )
    return allocator, server


def main():
    """Main demonstration function."""
    print("Stratum v2 Extended Channel Client Example")

    # the allocator is kept for as long as the server channel lives
    _allocator, server = upstream_channel()

    # OpenExtendedMiningChannel.Success carries the channel id, the target, the extranonce
    # prefix and the size of the extranonce the client rolls
    client = Sv2ExtendedChannelClient(
        channel_id=CHANNEL_ID,
        user_identity="miner",
        extranonce_prefix=Sv2ExtranoncePrefix.from_wire(server.get_extranonce_prefix()),
        target=server.get_target(),
        nominal_hashrate=1.0,
        version_rolling=True,
        rollable_extranonce_size=server.get_rollable_extranonce_size(),
        max_past_jobs=None,
    )

    # NewExtendedMiningJob without an ntime_start: a future job
    job_id = server.get_future_job_id_from_template_id(1)
    client.on_new_extended_mining_job(server.get_future_job(job_id).get_job_message())
    print(f"future jobs: {client.get_future_jobs_count()}")

    # SetNewPrevHash activates it
    server.on_set_new_prev_hash(
        SetNewPrevHashTemplateDistribution(
            template_id=1, prev_hash=PREV_HASH, ntime_start=NTIME, nbits=NBITS, target=bytes(32)
        )
    )
    client.on_set_new_prev_hash(
        SetNewPrevHashMining(
            channel_id=CHANNEL_ID, job_id=job_id, prev_hash=PREV_HASH, ntime_start=NTIME, nbits=NBITS
        )
    )
    print(f"active job: {client.get_active_job().job_message.job_id}")

    # the miner tries nonces; only a share the channel validates is sent upstream
    for nonce in range(1000):
        share = SubmitSharesExtended(
            channel_id=CHANNEL_ID,
            sequence_number=nonce,
            job_id=job_id,
            nonce=nonce,
            ntime=NTIME,
            version=VERSION,
            extranonce=bytes(ROLLABLE_EXTRANONCE_SIZE),
        )
        try:
            result = client.validate_share(share)
        except Sv2ClientExtendedChannelError.ShareValidationFailed:
            continue
        if isinstance(result, Sv2ClientShareValidationResult.BLOCK_FOUND):
            print("block found")
        print(f"share {nonce} validated: {result.share_hash.hex()}")

        # the upstream accepts it and answers with SubmitShares.Success, which the client
        # reports to the channel
        server.validate_share(share)
        accounting = server.get_share_accounting()
        client.on_share_acknowledgement(
            accounting.get_last_batch_accepted(), accounting.get_last_batch_work_sum()
        )
        break
    else:
        raise RuntimeError("no share out of 1000 was validated")

    accounting = client.get_share_accounting()
    print(
        f"validated: {accounting.get_validated_shares()}, "
        f"acknowledged: {accounting.get_acknowledged_shares()}"
    )


if __name__ == "__main__":
    main()
