"""
Certificate tests for sv2-uniffi.

A responder presents a certificate issued ahead of the handshake, and an initiator reports
the certificate it accepted or why it refused one.
"""

import time
import traceback

AUTHORITY_PRIV_KEY = bytes([
    101, 153, 94, 177, 150, 49, 244, 120, 164, 111, 250, 92, 241, 229, 69, 9, 30, 254, 149,
    14, 174, 172, 116, 130, 255, 220, 6, 235, 106, 137, 246, 151,
])
STATIC_PRIV_KEY = bytes([7] * 32)
OTHER_PRIV_KEY = bytes([9] * 32)


def handshake(authority_pub_key, static_priv_key, certificate):
    from sv2 import Sv2CodecState

    initiator = Sv2CodecState.new_initiator(authority_pub_key)
    responder = Sv2CodecState.new_responder(static_priv_key, certificate)
    return initiator, initiator.step_2(responder.step_1(initiator.step_0()))


def handshake_at(authority_pub_key, static_priv_key, certificate, now):
    """A handshake whose initiator checks the certificate at `now`: both sides and the
    certificate the initiator accepted."""
    from sv2 import Sv2CodecState

    initiator = Sv2CodecState.new_initiator(authority_pub_key)
    responder = Sv2CodecState.new_responder(static_priv_key, certificate)
    accepted = initiator.step_2_with_now(responder.step_1(initiator.step_0()), now)
    return initiator, responder, accepted


def test_certificates():
    """Test certificates issued ahead of the handshake."""
    try:
        from sv2 import (
            Sv2CodecError,
            Sv2CodecState,
            Sv2CertificateError,
            Sv2Decoder,
            Sv2Encoder,
            Sv2Message,
            SetupConnectionSuccess,
            sv2_codec_constants,
            sv2_certificate_check_validity_window,
            sv2_certificate_sign,
            sv2_certificate_verify,
            sv2_x_only_public_key,
        )

        authority_pub_key = sv2_x_only_public_key(AUTHORITY_PRIV_KEY)
        if authority_pub_key != bytes([
            36, 238, 60, 56, 4, 161, 170, 164, 192, 59, 128, 234, 25, 247, 165, 134,
            60, 145, 110, 137, 148, 183, 219, 148, 163, 186, 215, 238, 9, 43, 108, 231,
        ]):
            raise Exception("sv2_x_only_public_key did not derive the authority public key")
        static_pub_key = sv2_x_only_public_key(STATIC_PRIV_KEY)
        now = int(time.time())

        certificate = sv2_certificate_sign(
            AUTHORITY_PRIV_KEY, static_pub_key, now - 60, now + 3600
        )
        if len(certificate) != 74:
            raise Exception(f"certificate is {len(certificate)} bytes, want 74")
        sv2_certificate_verify(certificate, static_pub_key, authority_pub_key)

        # the initiator reports the certificate it accepted
        initiator, accepted = handshake(authority_pub_key, STATIC_PRIV_KEY, certificate)
        if not initiator.handshake_complete():
            raise Exception("handshake with a pre-issued certificate did not complete")
        if accepted.certificate != certificate:
            raise Exception("accepted certificate is not the one the responder presented")
        if accepted.server_static_pubkey != static_pub_key:
            raise Exception("accepted certificate names another static key")
        if accepted.authority_pubkey != authority_pub_key:
            raise Exception("accepted certificate names another authority key")
        if (accepted.valid_from, accepted.not_valid_after) != (now - 60, now + 3600):
            raise Exception("accepted certificate has another validity window")

        # a certificate issued for another static key does not verify, whatever its window
        other_pub_key = sv2_x_only_public_key(OTHER_PRIV_KEY)
        try:
            sv2_certificate_verify(certificate, other_pub_key, authority_pub_key)
            raise Exception("certificate verified for a static key it was not issued for")
        except Sv2CertificateError.InvalidSignature:
            pass
        try:
            handshake(authority_pub_key, OTHER_PRIV_KEY, certificate)
            raise Exception("initiator accepted a certificate issued for another static key")
        except Sv2CodecError.InvalidCertificate as e:
            if not isinstance(e.error, Sv2CertificateError.InvalidSignature):
                raise Exception(f"unexpected reason: {e.error}")
            if e.certificate != certificate:
                raise Exception("the error does not carry the certificate the responder sent")

        # an expired certificate is refused, and the initiator says so
        expired = sv2_certificate_sign(
            AUTHORITY_PRIV_KEY, static_pub_key, now - 7200, now - 3600
        )
        try:
            sv2_certificate_check_validity_window(expired, now)
            raise Exception("expired certificate passed the validity window check")
        except Sv2CertificateError.Expired as e:
            if e.not_valid_after != now - 3600:
                raise Exception("Expired carries another not_valid_after")
        try:
            handshake(authority_pub_key, STATIC_PRIV_KEY, expired)
            raise Exception("initiator accepted an expired certificate")
        except Sv2CodecError.InvalidCertificate as e:
            if not isinstance(e.error, Sv2CertificateError.Expired):
                raise Exception(f"unexpected reason: {e.error}")

        try:
            sv2_certificate_check_validity_window(certificate, now - 3600)
            raise Exception("certificate passed the validity window check before its start")
        except Sv2CertificateError.NotYetValid:
            pass

        # a certificate of a version the crate does not know is refused before its signature
        # is looked at
        other_version = bytearray(certificate)
        other_version[0] ^= 1
        other_version = bytes(other_version)
        try:
            sv2_certificate_verify(other_version, static_pub_key, authority_pub_key)
            raise Exception("a certificate of another version verified")
        except Sv2CertificateError.UnsupportedVersion as e:
            if e.version != 1:
                raise Exception("UnsupportedVersion carries another version")
        try:
            handshake(authority_pub_key, STATIC_PRIV_KEY, other_version)
            raise Exception("initiator accepted a certificate of another version")
        except Sv2CodecError.InvalidCertificate as e:
            if not isinstance(e.error, Sv2CertificateError.UnsupportedVersion):
                raise Exception(f"unexpected reason: {e.error}")

        # a validity window that ends before it starts holds no time at all
        empty = sv2_certificate_sign(AUTHORITY_PRIV_KEY, static_pub_key, now + 60, now - 60)
        try:
            sv2_certificate_check_validity_window(empty, now)
            raise Exception("an empty validity window passed the check")
        except Sv2CertificateError.EmptyValidityWindow:
            pass

        # the initiator names these reasons too
        not_yet = sv2_certificate_sign(AUTHORITY_PRIV_KEY, static_pub_key, now + 3600, now + 7200)
        for refused, reason in (
            (empty, Sv2CertificateError.EmptyValidityWindow),
            (not_yet, Sv2CertificateError.NotYetValid),
        ):
            try:
                handshake(authority_pub_key, STATIC_PRIV_KEY, refused)
                raise Exception(f"initiator accepted a certificate that is {reason.__name__}")
            except Sv2CodecError.InvalidCertificate as e:
                if not isinstance(e.error, reason):
                    raise Exception(f"unexpected reason: {e.error}")

        # arguments that cannot be read
        try:
            Sv2CodecState.new_responder(STATIC_PRIV_KEY, certificate[:-1])
            raise Exception("new_responder accepted a short certificate")
        except Sv2CodecError.BadCertificate:
            pass
        try:
            sv2_certificate_sign(b"short", static_pub_key, now, now + 1)
            raise Exception("sv2_certificate_sign accepted a short authority key")
        except Sv2CertificateError.BadKey:
            pass

        # the handshake messages are as long as the constants say
        constants = sv2_codec_constants()
        initiator = Sv2CodecState.new_initiator(authority_pub_key)
        responder = Sv2CodecState.new_responder(STATIC_PRIV_KEY, certificate)
        step_0 = initiator.step_0()
        if constants.responder_expected_message_size != len(step_0):
            raise Exception("the message of step_0 is not as long as a responder expects")
        step_1 = responder.step_1(step_0)
        if constants.initiator_sent_expected_message_size != len(step_1):
            raise Exception("the message of step_1 is not as long as an initiator expects")

        # an initiator given the time checks the certificate at that time
        initiator, responder, accepted = handshake_at(authority_pub_key, STATIC_PRIV_KEY, expired, now - 5400)
        if not initiator.handshake_complete():
            raise Exception("handshake at a time inside the window of the certificate did not complete")
        if accepted.certificate != expired:
            raise Exception("the certificate accepted at a given time is not the one the responder presented")
        for at, reason in (
            (now + 7200, Sv2CertificateError.Expired),
            (now - 3600, Sv2CertificateError.NotYetValid),
        ):
            try:
                handshake_at(authority_pub_key, STATIC_PRIV_KEY, certificate, at)
                raise Exception(f"initiator accepted a certificate that is {reason.__name__} at the time given")
            except Sv2CodecError.InvalidCertificate as e:
                if not isinstance(e.error, reason):
                    raise Exception(f"unexpected reason: {e.error}")

        # an encoder and a decoder of a given capacity work as the default ones do
        success = Sv2Message.SETUP_CONNECTION_SUCCESS(SetupConnectionSuccess(used_version=2, flags=0))
        for capacity in (0, 16, 1 << 20):
            encoder = Sv2Encoder.with_capacity(capacity)
            decoder = Sv2Decoder.with_capacity(capacity)
            frame = encoder.encode(success, initiator)
            offset = 0
            while True:
                size = decoder.buffer_size()
                chunk = frame[offset:offset + size]
                offset += size
                try:
                    decoded = decoder.try_decode(chunk, responder)
                    break
                except Sv2CodecError.MissingBytes:
                    continue
            if offset != len(frame) or not decoded.is_SETUP_CONNECTION_SUCCESS() or decoded.message.used_version != 2:
                raise Exception("an encoder and a decoder of a given capacity did not round trip a message")
        try:
            Sv2Encoder.with_capacity(2**64 - 1)
            raise Exception("Sv2Encoder.with_capacity accepted a capacity no allocation can have")
        except Sv2CodecError.InvalidCapacity:
            pass
        try:
            Sv2Decoder.with_capacity(2**64 - 1)
            raise Exception("Sv2Decoder.with_capacity accepted a capacity no allocation can have")
        except Sv2CodecError.InvalidCapacity:
            pass

        print("✓ Certificate test passed")
        return True

    except Exception as e:
        print(f"✗ Certificate test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_certificates()
    exit(0 if success else 1)
