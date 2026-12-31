#!/usr/bin/env python3
"""
Stratum V2 mining server example

Miners and proxies can connect to this server and mine. It opens standard and extended channels,
keeps them in work, checks every share, and answers the other requests of a client.

    python3 examples/server_example.py [host [port]]

It listens on 127.0.0.1:34254 unless told otherwise. Clients need the public key of its authority,
which is the one of the SRI examples:

    9auqWEzQDVyd2oe1JVGFLMLHZtCo2FFqZwtKA5gd9xbuEu7PH72

Where it stops:

- No Bitcoin node is behind it. It makes up a block template every 20 seconds and a block every 60,
  so a block that a miner finds goes nowhere. template_distribution_example.py gets real templates.
  Those for the next block come ahead of it, and each says what its coinbase can pay.
- It sets the target of a channel by the hashrate its client names, and leaves it there. Pools
  adjust it to the shares that arrive: see Sv2VardiffState. Here, thousands of shares on one channel
  within a few blocks end the connection.
- It logs shares and forgets them, and takes any user identity. A pool pays for shares, so it
  stores them, and it knows its users.
- It has no Job Declaration, so it refuses clients that want to choose their own transactions.
- It supports no extension of the protocol, except for the negotiation of extensions itself.
- Every channel gets jobs of its own. On a connection with many channels, one job for the whole
  group saves bandwidth: see Sv2GroupChannelServer.
- It does not limit how many connections or channels one client opens, nor how fast it sends. That
  fills the log, and even a channel that is refused can use up an extranonce prefix. All clients
  share one thread, so new work for thousands of channels, or a message of many megabytes, keeps
  everybody else waiting.
- It signs its certificates with the secret key of its authority, which is in this file. Outside of
  development that key is kept elsewhere: see Sv2CodecState.new_responder.

The error codes it sends are those of sv2_common_messages_constants, sv2_mining_constants and the
channels of the bindings. A pool has to document what its error codes mean.
"""

import asyncio
import itertools
import logging
import os
import sys
import time

import base58
import sv2
from sv2 import Sv2Message

# The secret key of the authority of the SRI examples. Never use it outside of them.
AUTHORITY_SECRET_KEY = "mkDLTBBRxdBv998612qipDYoTK3YUrqLe8uWw7gu3iXbSrn2n"
CERTIFICATE_SECONDS = 24 * 60 * 60

# The protocol version this server speaks.
SUPPORTED_VERSION = 2

TEMPLATE_SECONDS = 20
TEMPLATES_PER_BLOCK = 3
# About as hard as mining on the Bitcoin network, so hardly any share is a block.
NBITS = 0x1701F0CC
# The only output of every coinbase, with a made-up script.
REWARD = sv2.TxOutput(value=312_500_000, script_pubkey=bytes.fromhex("0014" + "00" * 20))
POOL_TAG = "example"

SHARES_PER_MINUTE = 6.0
# Every accepted share is acknowledged at once. A bigger batch also needs a timer that calls
# close_partial_share_batch, because no share may wait for more than 60 seconds.
SHARE_BATCH_SIZE = 1

# An extranonce is made of the ID of the server, the index of the channel, random bytes that keep a
# client from guessing which prefix comes next, and the bytes an extended channel leaves to its
# client. Servers whose shares are accounted together need different IDs.
SERVER_ID = b"\x01"
MAX_CHANNELS = 2**24
RANDOM_BYTES = 4
CLIENT_BYTES = 16
EXTRANONCE_BYTES = (
    len(SERVER_ID) + sv2.sv2_extranonce_bytes_needed(MAX_CHANNELS) + RANDOM_BYTES + CLIENT_BYTES
)

# All the channels of a connection are in this group. Groups and channels share their IDs, so the
# IDs of the channels start after it.
GROUP_ID = 1

# How long a client may go without an open channel, connecting included.
NO_CHANNEL_SECONDS = 60
# How long a client may take to read what it is sent at once, which can be new jobs for all of its
# channels. One that sends nothing meanwhile has until the next template.
WRITE_SECONDS = 10

# What the bindings raise for a request that has to be refused. See error_code_of.
REFUSALS = (
    sv2.Sv2ExtranonceAllocatorError,
    sv2.Sv2ServerExtendedChannelError,
    sv2.Sv2ServerStandardChannelError,
)


class Work:
    """
    A block template and the block it builds on, both made up.

    A Template Provider sends the first as NewTemplate and the second as SetNewPrevHash.
    """

    def __init__(self, previous=None):
        self.template_id = previous.template_id + 1 if previous else 1
        if self.template_id % TEMPLATES_PER_BLOCK == 1:
            self.prev_hash = os.urandom(32)
            self.ntime_start = int(time.time())
        else:
            self.prev_hash = previous.prev_hash
            self.ntime_start = previous.ntime_start
        # The other transactions of the block, made up anew as if more had arrived. A node picks
        # them by their fees: choosing them to extend the search space is forbidden.
        self.merkle_path = [os.urandom(32)]

    def new_template(self, future):
        return sv2.NewTemplate(
            template_id=self.template_id,
            future_template=future,
            version=0x20000000,
            coinbase_tx_version=2,
            coinbase_prefix=bytes.fromhex("03a0bb0d"),  # BIP34: the height, here 900,000
            coinbase_tx_input_sequence=0xFFFFFFFF,
            coinbase_tx_value_remaining=REWARD.value,
            coinbase_tx_outputs_count=0,
            coinbase_tx_outputs=b"",
            coinbase_tx_locktime=0,
            merkle_path=self.merkle_path,
        )

    def set_new_prev_hash(self):
        return sv2.SetNewPrevHashTemplateDistribution(
            template_id=self.template_id,
            prev_hash=self.prev_hash,
            ntime_start=self.ntime_start,
            nbits=NBITS,
            target=bytes(32),  # not looked at: a channel takes the network target from nbits
        )


class Channel:
    """An open channel, standard or extended, and what the server keeps next to it."""

    def __init__(self, client, inner):
        self.client = client
        self.inner = inner
        self.id = inner.get_channel_id()
        self.extended = isinstance(inner, sv2.Sv2ExtendedChannelServer)
        self.prev_hash = None

    def set_work(self, work):
        """Put the channel on new work, and tell the client."""
        new_block = self.prev_hash != work.prev_hash
        self.prev_hash = work.prev_hash
        self.inner.on_new_template(work.new_template(future=new_block), [REWARD])
        if not new_block:
            self.send_job(self.inner.get_active_job())
            return
        # Work on another block, the first of a channel included, takes two messages: a job without
        # a start time, and SetNewPrevHash, which starts it.
        job_id = self.inner.get_future_job_id_from_template_id(work.template_id)
        self.send_job(self.inner.get_future_job(job_id))
        self.inner.on_set_new_prev_hash(work.set_new_prev_hash())
        new_prev_hash = sv2.SetNewPrevHashMining(
            channel_id=self.id,
            job_id=job_id,
            prev_hash=work.prev_hash,
            ntime_start=work.ntime_start,
            nbits=NBITS,
        )
        self.client.send(Sv2Message.SET_NEW_PREV_HASH_MINING(new_prev_hash))

    def send_job(self, job):
        if self.extended:
            self.client.send(Sv2Message.NEW_EXTENDED_MINING_JOB(job.get_job_message()))
        else:
            self.client.send(Sv2Message.NEW_MINING_JOB(job.get_job_message()))


class Client:
    """One connection and its channels."""

    def __init__(self, server, reader, writer):
        self.server = server
        self.reader = reader
        self.writer = writer
        self.name = "{}:{}".format(*writer.get_extra_info("peername"))
        self.codec = sv2.Sv2CodecState.new_responder_with_authority(
            base58.b58decode_check(AUTHORITY_SECRET_KEY), CERTIFICATE_SECONDS
        )
        self.encoder = sv2.Sv2Encoder()
        self.decoder = sv2.Sv2Decoder()
        self.requires_standard_jobs = False
        self.channels = {}
        self.channel_ids = itertools.count(GROUP_ID + 1)
        self.deadline = time.monotonic() + NO_CHANNEL_SECONDS
        self.unsent_since = time.monotonic()

    def log(self, text):
        logging.info("%s %s", self.name, text)

    async def run(self):
        """Talk to the client until one side ends the connection."""
        size = sv2.sv2_codec_constants().responder_expected_message_size
        self.writer.write(self.codec.step_1(await self.read(size)))
        await self.set_up()
        # Have drain() wait until everything is sent, and not only most of it.
        self.writer.transport.set_write_buffer_limits(0)
        while True:
            self.answer(await self.receive())
            # While the client does not read its answers, nothing more is read from it.
            await asyncio.wait_for(self.writer.drain(), WRITE_SECONDS)

    async def read(self, size):
        """Some bytes of the client. While it has no channel, it has until the deadline."""
        await asyncio.sleep(0)  # The others get their turn, however much this client sends.
        timeout = None if self.channels else self.deadline - time.monotonic()
        return await asyncio.wait_for(self.reader.readexactly(size), timeout)

    async def receive(self):
        """The next message. One of an extension the server does not know is skipped."""
        while True:
            data = await self.read(self.decoder.buffer_size())
            try:
                return self.decoder.try_decode(data, self.codec).message
            except sv2.Sv2CodecError.MissingBytes:
                pass
            except sv2.Sv2CodecError.UnknownExtension as e:
                self.log(f"ignored a message of extension {e.extension_type:#06x}")

    def send(self, message):
        """Queue a message. Nothing waits here, so that a slow client does not hold up new work."""
        now = time.monotonic()
        if not self.writer.transport.get_write_buffer_size():
            self.unsent_since = now
        elif now - self.unsent_since > WRITE_SECONDS:
            raise ConnectionError("the client does not read what it is sent")
        self.writer.write(self.encoder.encode(message, self.codec))

    async def set_up(self):
        """Accept or refuse the SetupConnection of the client."""
        setup = await self.receive()
        if not isinstance(setup, sv2.SetupConnection):
            raise ConnectionError("SetupConnection has to come first")
        constants = sv2.sv2_common_messages_constants()
        used_version = sv2.sv2_setup_connection_get_version(
            setup, SUPPORTED_VERSION, SUPPORTED_VERSION
        )
        flags = 0
        if setup.protocol != constants.sv2_mining_protocol_discriminant:
            error_code = constants.error_code_setup_connection_unsupported_protocol
        elif sv2.sv2_has_work_selection(setup.flags):
            # The error names every flag the server does not support, and here that is only
            # REQUIRES_WORK_SELECTION, bit 1. The bindings have no constants for the flag bits:
            # https://github.com/stratum-mining/stratum/issues/2075
            flags = 0b010
            error_code = constants.error_code_setup_connection_unsupported_feature_flags
        elif used_version is None:
            error_code = constants.error_code_setup_connection_protocol_version_mismatch
        else:
            self.requires_standard_jobs = sv2.sv2_has_requires_std_job(setup.flags)
            self.log(f"connected: {setup.vendor} {setup.hardware_version} {setup.firmware}")
            # The flags of this answer are what the server requires of the client: nothing.
            success = sv2.SetupConnectionSuccess(used_version=used_version, flags=0)
            self.send(Sv2Message.SETUP_CONNECTION_SUCCESS(success))
            return
        error = sv2.SetupConnectionError(flags=flags, error_code=error_code)
        self.send(Sv2Message.SETUP_CONNECTION_ERROR(error))
        # Closing with bytes of the client left unread resets the connection, so the refusal gets a
        # second to arrive first. One that takes longer can still be lost.
        await asyncio.sleep(1)
        raise ConnectionError(f"refused: {error_code}")

    def answer(self, message):
        if isinstance(message, (sv2.SubmitSharesStandard, sv2.SubmitSharesExtended)):
            self.check_share(message)
        elif isinstance(message, (sv2.OpenStandardMiningChannel, sv2.OpenExtendedMiningChannel)):
            self.open_channel(message)
        elif isinstance(message, sv2.UpdateChannel):
            self.update_channel(message)
        elif isinstance(message, sv2.CloseChannel):
            self.close_channel(message)
        elif isinstance(message, sv2.SetCustomMiningJob):
            constants = sv2.sv2_mining_constants()
            error = sv2.SetCustomMiningJobError(
                channel_id=message.channel_id,
                request_id=message.request_id,
                error_code=constants.error_code_set_custom_mining_job_jd_not_supported,
            )
            self.send(Sv2Message.SET_CUSTOM_MINING_JOB_ERROR(error))
        elif isinstance(message, sv2.RequestExtensions):
            self.negotiate_extensions(message)
        else:
            # Nothing else is for a mining server, and a message it has no use for does no harm.
            self.log(f"ignored {type(message).__name__}")

    def open_channel(self, request):
        extended = isinstance(request, sv2.OpenExtendedMiningChannel)
        if extended and self.requires_standard_jobs:
            constants = sv2.sv2_mining_constants()
            self.refuse_channel(
                request,
                constants.error_code_open_mining_channel_extended_channels_not_supported_for_standard_jobs,
            )
            return
        settings = dict(
            channel_id=next(self.channel_ids),
            user_identity=request.user_identity,
            max_target=request.max_target,
            nominal_hashrate=request.nominal_hash_rate,
            share_batch_size=SHARE_BATCH_SIZE,
            expected_share_per_minute=SHARES_PER_MINUTE,
            pool_tag_string=POOL_TAG,
            max_past_jobs=None,
        )
        allocator = self.server.allocator
        try:
            if extended:
                inner = sv2.Sv2ExtendedChannelServer(
                    extranonce_prefix=allocator.allocate_extended(request.min_extranonce_size),
                    rollable_extranonce_size=CLIENT_BYTES,
                    version_rolling_allowed=True,
                    **settings,
                )
            else:
                inner = sv2.Sv2StandardChannelServer(
                    extranonce_prefix=allocator.allocate_standard(), **settings
                )
        except REFUSALS as e:
            self.refuse_channel(request, error_code_of(e))
            return

        channel = Channel(self, inner)
        self.channels[channel.id] = channel
        self.log(f"opened channel {channel.id} for {request.user_identity!r}")
        fields = dict(
            request_id=request.request_id,
            channel_id=channel.id,
            target=inner.get_target(),
            extranonce_prefix=inner.get_extranonce_prefix(),
            group_channel_id=GROUP_ID,
        )
        if extended:
            success = sv2.OpenExtendedMiningChannelSuccess(
                extranonce_size=inner.get_rollable_extranonce_size(), **fields
            )
            self.send(Sv2Message.OPEN_EXTENDED_MINING_CHANNEL_SUCCESS(success))
        else:
            success = sv2.OpenStandardMiningChannelSuccess(**fields)
            self.send(Sv2Message.OPEN_STANDARD_MINING_CHANNEL_SUCCESS(success))
        channel.set_work(self.server.work)

    def refuse_channel(self, request, error_code):
        self.log(f"was refused a channel: {error_code}")
        error = sv2.OpenMiningChannelError(request_id=request.request_id, error_code=error_code)
        self.send(Sv2Message.OPEN_MINING_CHANNEL_ERROR(error))

    def update_channel(self, request):
        channel = self.channels.get(request.channel_id)
        if channel is None:
            error_code = sv2.sv2_mining_constants().error_code_update_channel_invalid_channel_id
        else:
            try:
                channel.inner.update_channel(request.nominal_hash_rate, request.max_target)
                # There is no answer that accepts an UpdateChannel, only the target that follows
                # from it. It holds for the jobs to come.
                target = sv2.SetTarget(channel_id=channel.id, target=channel.inner.get_target())
                self.send(Sv2Message.SET_TARGET(target))
                return
            except REFUSALS as e:
                error_code = error_code_of(e)
        error = sv2.UpdateChannelError(channel_id=request.channel_id, error_code=error_code)
        self.send(Sv2Message.UPDATE_CHANNEL_ERROR(error))

    def close_channel(self, request):
        self.log(f"closes channel {request.channel_id}: {request.reason_code}")
        had_channels = bool(self.channels)
        if request.channel_id == GROUP_ID:
            # Closing the group closes every channel in it.
            self.channels.clear()
        else:
            self.channels.pop(request.channel_id, None)
        if had_channels and not self.channels:
            self.deadline = time.monotonic() + NO_CHANNEL_SECONDS

    def check_share(self, share):
        channel = self.channels.get(share.channel_id)
        if channel is None or channel.extended != isinstance(share, sv2.SubmitSharesExtended):
            constants = sv2.sv2_mining_constants()
            self.refuse_share(share, constants.error_code_submit_shares_invalid_channel_id)
            return
        try:
            result = channel.inner.validate_share(share)
        except REFUSALS as e:
            self.refuse_share(share, error_code_of(e))
            return

        self.log(f"share accepted on channel {channel.id}")
        found_block = result.is_BLOCK_FOUND()
        if found_block:
            # With a Template Provider, this is where SubmitSolution is sent, if the hash meets the
            # target of its SetNewPrevHash too.
            self.log("found a block")
        accounting = channel.inner.get_share_accounting()
        # A block closes its batch, full or not.
        if found_block or accounting.should_acknowledge():
            success = sv2.SubmitSharesSuccess(
                channel_id=channel.id,
                last_sequence_number=accounting.get_last_share_sequence_number(),
                new_submits_accepted_count=accounting.get_last_batch_accepted(),
                new_shares_sum=accounting.get_last_batch_work_sum(),
            )
            self.send(Sv2Message.SUBMIT_SHARES_SUCCESS(success))

    def refuse_share(self, share, error_code):
        self.log(f"share refused on channel {share.channel_id}: {error_code}")
        error = sv2.SubmitSharesError(
            channel_id=share.channel_id,
            sequence_number=share.sequence_number,
            error_code=error_code,
        )
        self.send(Sv2Message.SUBMIT_SHARES_ERROR(error))

    def negotiate_extensions(self, request):
        """The only extension the server supports is 0x0001, which defines this request."""
        supported = sv2.sv2_extensions_constants().extension_type_extensions_negotiation
        if supported in request.requested_extensions:
            success = sv2.RequestExtensionsSuccess(
                request_id=request.request_id, supported_extensions=[supported]
            )
            self.send(Sv2Message.REQUEST_EXTENSIONS_SUCCESS(success))
            return
        error = sv2.RequestExtensionsError(
            request_id=request.request_id,
            unsupported_extensions=request.requested_extensions,
            required_extensions=[],
        )
        self.send(Sv2Message.REQUEST_EXTENSIONS_ERROR(error))


def error_code_of(error):
    """The error code to answer with. An error without one ends the connection."""
    constants = sv2.sv2_mining_constants()
    if isinstance(error, sv2.Sv2ExtranonceAllocatorError.InvalidRollableSize):
        return constants.error_code_open_mining_channel_min_extranonce_size_too_large
    if isinstance(error, sv2.Sv2ExtranonceAllocatorError.CapacityExhausted):
        return constants.error_code_open_mining_channel_channel_capacity_exhausted
    if getattr(error, "error_code", None) is None:
        raise error
    return error.error_code


class Server:
    """What the connections share. All of it runs in one thread, so nothing here is locked."""

    def __init__(self):
        self.clients = set()
        self.allocator = sv2.Sv2ExtranonceAllocator(
            local_prefix_bytes=SERVER_ID,
            total_extranonce_len=EXTRANONCE_BYTES,
            max_channels=MAX_CHANNELS,
            random_len=RANDOM_BYTES,
            seed=os.urandom(16),
        )
        self.work = None
        self.new_work()

    def new_work(self):
        self.work = Work(self.work)
        logging.info("template %d on block %s", self.work.template_id, self.work.prev_hash.hex())
        # The allocator hands out the prefix of a closed channel again some blocks later. It has to
        # know each block before a channel works on it.
        self.allocator.set_prev_hash(self.work.prev_hash)
        for client in self.clients:
            try:
                for channel in client.channels.values():
                    channel.set_work(self.work)
            except Exception as e:
                client.log(f"gets no more work: {e!r}")
                client.writer.transport.abort()

    async def serve(self, reader, writer):
        client = Client(self, reader, writer)
        self.clients.add(client)
        try:
            await client.run()
        except Exception as e:
            client.log(f"disconnected: {e!r}")
        finally:
            self.clients.remove(client)
            client.channels.clear()
            writer.transport.abort()

    async def run(self, host="127.0.0.1", port=34254):
        await asyncio.start_server(self.serve, host, port)
        logging.info("listening on %s:%s", host, port)
        while True:
            await asyncio.sleep(TEMPLATE_SECONDS)
            self.new_work()


if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    try:
        asyncio.run(Server().run(*sys.argv[1:]))
    except KeyboardInterrupt:
        pass
