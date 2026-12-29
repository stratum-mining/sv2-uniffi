#!/usr/bin/env python3
"""
Error handling tests for sv2-uniffi.

Tests that verify proper error handling and exception raising.
"""

import traceback

def test_error_handling():
    """Test error handling."""
    try:
        from sv2 import Sv2CodecState, Sv2CodecError
        
        # Test invalid key size
        try:
            invalid_key = b"too_short"
            Sv2CodecState.new_initiator(invalid_key)
            print("✗ Error handling test failed - should have thrown exception")
            return False
        except Sv2CodecError.BadKey:
            # Expected error
            pass
        try:
            Sv2CodecState.new_responder_with_authority(b"bad_private", 86400)
            raise Exception("a short authority private key was accepted")
        except Sv2CodecError.BadKey:
            pass
        try:
            Sv2CodecState.new_responder_with_authority(b"\x07" * 32, 86400).step_1(b"\x00\x01\x02")
            raise Exception("a short first handshake message was accepted")
        except Sv2CodecError.BadInitiatorFrame:
            pass
        
        # Note: Random 32-byte keys may or may not fail depending on the cryptographic implementation
        # so we don't test that case to avoid flaky tests

        from sv2 import (
            SetupConnectionSuccess,
            Sv2Decoder,
            Sv2Encoder,
            Sv2Message,
            sv2_x_only_public_key,
        )
        from test_certificates import AUTHORITY_PRIV_KEY

        def session_pair():
            initiator = Sv2CodecState.new_initiator(sv2_x_only_public_key(AUTHORITY_PRIV_KEY))
            responder = Sv2CodecState.new_responder_with_authority(AUTHORITY_PRIV_KEY, 86400)
            return initiator, responder

        def expect(error, call, what):
            try:
                call()
            except error:
                return
            raise Exception(f"{what}: expected {error.__name__}")

        def decode(decoder, frame, state):
            offset = 0
            while True:
                size = decoder.buffer_size()
                chunk = frame[offset:offset + size]
                offset += size
                try:
                    return decoder.try_decode(chunk, state)
                except Sv2CodecError.MissingBytes:
                    continue

        message = Sv2Message.SETUP_CONNECTION_SUCCESS(
            SetupConnectionSuccess(used_version=2, flags=0)
        )

        # nothing is encoded or read before the handshake is complete
        initiator, responder = session_pair()
        expect(
            Sv2CodecError.NotInTransportMode,
            lambda: Sv2Encoder().encode(message, initiator),
            "encode before the handshake",
        )
        decoder = Sv2Decoder()
        expect(
            Sv2CodecError.NotInTransportMode,
            lambda: decoder.try_decode(bytes(decoder.buffer_size()), initiator),
            "try_decode before the handshake",
        )

        # a handshake step that fails ends the handshake: the reply as the responder sent it
        # is refused afterwards
        step_1 = responder.step_1(initiator.step_0())
        tampered = bytearray(step_1)
        tampered[100] ^= 1
        expect(Sv2CodecError.FailedHandshakeStep2, lambda: initiator.step_2(bytes(tampered)), "tampered step 2")
        expect(Sv2CodecError.FailedHandshakeStep2, lambda: initiator.step_2(step_1), "step 2 after a failed one")
        if initiator.handshake_complete():
            raise Exception("a failed handshake is complete")

        # messages the crates refuse to encode, on a session that goes on afterwards
        import math
        from sv2 import (
            NewExtendedMiningJob,
            SetupConnection,
            Sv2MessageError,
            UpdateChannel,
        )

        initiator, responder = session_pair()
        initiator.step_2(responder.step_1(initiator.step_0()))
        encoder = Sv2Encoder()

        def setup_connection(protocol, vendor):
            return Sv2Message.SETUP_CONNECTION(
                SetupConnection(
                    protocol=protocol,
                    min_version=2,
                    max_version=2,
                    flags=0,
                    endpoint_host="pool.example.com",
                    endpoint_port=3333,
                    vendor=vendor,
                    hardware_version="v1",
                    firmware="1.0.0",
                    device_id="dev",
                )
            )

        def expect_message_error(reason, sv2_message, what):
            try:
                encoder.encode(sv2_message, initiator)
            except Sv2CodecError.Sv2MessagesError as e:
                if not isinstance(e.error, reason):
                    raise Exception(f"{what}: refused as {e.error}")
                return
            raise Exception(f"{what}: message was encoded")

        for vendor in ("Min\ner", "Minér"):
            expect_message_error(
                Sv2MessageError.FailedToSerializeString,
                setup_connection(0, vendor),
                "string outside printable ASCII",
            )
        expect_message_error(
            Sv2MessageError.FailedToSerializeByteArray,
            Sv2Message.NEW_EXTENDED_MINING_JOB(
                NewExtendedMiningJob(
                    channel_id=0,
                    job_id=0,
                    ntime_start=None,
                    version=0,
                    version_rolling_allowed=True,
                    merkle_path=[bytes(32)] * 256,
                    coinbase_tx_prefix=b"",
                    coinbase_tx_suffix=b"",
                )
            ),
            "sequence longer than its type allows",
        )
        for hashrate in (math.nan, math.inf, -1.0, -0.0):
            expect(
                Sv2CodecError.FailedToConvertMessageToFrame,
                lambda: encoder.encode(
                    Sv2Message.UPDATE_CHANNEL(
                        UpdateChannel(channel_id=1, nominal_hash_rate=hashrate, max_target=b"\xff" * 32)
                    ),
                    initiator,
                ),
                f"nominal hash rate of {hashrate}",
            )

        # a protocol the crate has no name for is encoded and decoded as it is
        decoded = decode(Sv2Decoder(), encoder.encode(setup_connection(0x7F, "Miner"), initiator), responder)
        if not decoded.is_SETUP_CONNECTION() or decoded.message.protocol != 0x7F:
            raise Exception("a protocol the crate has no name for did not round trip")

        # a frame longer than a chunk is read a chunk at a time, and the decoder then asks
        # for the next encrypted header
        from sv2 import RequestTransactionDataSuccess

        transaction = bytes([0xAB]) * 200_000
        long_frame = encoder.encode(
            Sv2Message.REQUEST_TRANSACTION_DATA_SUCCESS(
                RequestTransactionDataSuccess(template_id=1, excess_data=b"", transaction_list=[transaction])
            ),
            initiator,
        )
        long_decoder = Sv2Decoder()
        offset = 0
        rounds = 0
        while True:
            size = long_decoder.buffer_size()
            if not 1 <= size <= 65535:
                raise Exception(f"the decoder asked for {size} bytes")
            rounds += 1
            try:
                long_message = long_decoder.try_decode(long_frame[offset:offset + size], responder)
                offset += size
                break
            except Sv2CodecError.MissingBytes:
                offset += size
        if offset != len(long_frame) or rounds < 4:
            raise Exception("a frame of 200000 bytes was not read in several rounds")
        if long_message.message.transaction_list != [transaction]:
            raise Exception("a frame longer than a chunk did not round trip")
        if long_decoder.buffer_size() != 22:
            raise Exception("the decoder does not ask for the next encrypted header after a frame")

        # a frame that fails to decrypt ends the session for reading: the frame as it was
        # sent is refused afterwards
        initiator, responder = session_pair()
        initiator.step_2(responder.step_1(initiator.step_0()))
        frame = Sv2Encoder().encode(message, initiator)
        tampered = bytearray(frame)
        tampered[0] ^= 1
        expect(
            Sv2CodecError.FailedToDecryptFrame,
            lambda: decode(Sv2Decoder(), bytes(tampered), responder),
            "tampered frame",
        )
        expect(
            Sv2CodecError.FailedToDecryptFrame,
            lambda: decode(Sv2Decoder(), frame, responder),
            "frame after one that failed to decrypt",
        )

        print("✓ Error handling test passed")
        return True
    except Exception as e:
        print(f"✗ Error handling test failed: {e}")
        traceback.print_exc()
        return False

if __name__ == "__main__":
    success = test_error_handling()
    exit(0 if success else 1) 