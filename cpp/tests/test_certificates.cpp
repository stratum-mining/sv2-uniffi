#include <chrono>
#include <cstdint>
#include <limits>
#include <vector>

#include "test_utils.hpp"

namespace {

struct Handshake {
    std::shared_ptr<sv2::Sv2CodecState> initiator;
    sv2::Sv2Certificate accepted;
};

Handshake handshake(
    const std::vector<uint8_t> &authority_pub_key,
    const std::vector<uint8_t> &static_priv_key,
    const std::vector<uint8_t> &certificate
) {
    auto initiator = sv2::Sv2CodecState::new_initiator(authority_pub_key);
    auto responder = sv2::Sv2CodecState::new_responder(static_priv_key, certificate);
    auto accepted = initiator->step_2(responder->step_1(initiator->step_0()));
    return Handshake{initiator, accepted};
}

// A handshake whose initiator checks the certificate at `now`: both sides and the certificate
// the initiator accepted.
struct HandshakeAt {
    std::shared_ptr<sv2::Sv2CodecState> initiator;
    std::shared_ptr<sv2::Sv2CodecState> responder;
    sv2::Sv2Certificate accepted;
};

HandshakeAt handshake_at(
    const std::vector<uint8_t> &authority_pub_key,
    const std::vector<uint8_t> &static_priv_key,
    const std::vector<uint8_t> &certificate,
    uint32_t now
) {
    auto initiator = sv2::Sv2CodecState::new_initiator(authority_pub_key);
    auto responder = sv2::Sv2CodecState::new_responder(static_priv_key, certificate);
    auto accepted = initiator->step_2_with_now(responder->step_1(initiator->step_0()), now);
    return HandshakeAt{initiator, responder, accepted};
}

template <typename Error, typename Call>
void expect_error(Call call, const std::string &what) {
    try {
        call();
    } catch (const Error &) {
        return;
    }
    throw std::runtime_error(what);
}

template <typename Reason, typename Call>
void expect_refused_certificate(Call call, const std::string &what) {
    try {
        call();
    } catch (const sv2::sv2_codec_error::InvalidCertificate &e) {
        try {
            e.error->throw_underlying();
        } catch (const Reason &) {
            return;
        }
    }
    throw std::runtime_error(what);
}

} // namespace

int main() {
    return sv2cpp::test::run_test("Certificate test", [] {
        using namespace sv2cpp::test;

        const auto static_priv_key = repeated_byte(7, 32);
        const auto other_priv_key = repeated_byte(9, 32);
        const auto authority_pub_key = sv2::sv2_x_only_public_key(authority_private_key());
        const auto static_pub_key = sv2::sv2_x_only_public_key(static_priv_key);
        const auto now = static_cast<uint32_t>(
            std::chrono::duration_cast<std::chrono::seconds>(
                std::chrono::system_clock::now().time_since_epoch()
            ).count()
        );

        require(authority_pub_key == authority_public_key(), "derived authority key differs");

        const auto certificate = sv2::sv2_certificate_sign(
            authority_private_key(), static_pub_key, now - 60, now + 3600
        );
        require_eq(certificate.size(), std::size_t{74}, "certificate is not 74 bytes");
        sv2::sv2_certificate_verify(certificate, static_pub_key, authority_pub_key);

        // The initiator reports the certificate it accepted.
        const auto done = handshake(authority_pub_key, static_priv_key, certificate);
        require(done.initiator->handshake_complete(), "handshake did not complete");
        require(done.accepted.certificate == certificate, "another certificate was accepted");
        require(done.accepted.server_static_pubkey == static_pub_key, "another static key");
        require(done.accepted.authority_pubkey == authority_pub_key, "another authority key");
        require_eq(done.accepted.valid_from, now - 60, "another valid_from");
        require_eq(done.accepted.not_valid_after, now + 3600, "another not_valid_after");

        // A certificate issued for another static key does not verify.
        expect_error<sv2::sv2_certificate_error::InvalidSignature>(
            [&] {
                sv2::sv2_certificate_verify(
                    certificate, sv2::sv2_x_only_public_key(other_priv_key), authority_pub_key
                );
            },
            "certificate verified for a static key it was not issued for"
        );
        expect_refused_certificate<sv2::sv2_certificate_error::InvalidSignature>(
            [&] { handshake(authority_pub_key, other_priv_key, certificate); },
            "initiator accepted a certificate issued for another static key"
        );
        try {
            handshake(authority_pub_key, other_priv_key, certificate);
        } catch (const sv2::sv2_codec_error::InvalidCertificate &e) {
            require(e.certificate == certificate, "the error does not carry the certificate the responder sent");
        }

        // An expired certificate is refused, and the initiator says so.
        const auto expired = sv2::sv2_certificate_sign(
            authority_private_key(), static_pub_key, now - 7200, now - 3600
        );
        try {
            sv2::sv2_certificate_check_validity_window(expired, now);
            throw std::runtime_error("expired certificate passed the validity window check");
        } catch (const sv2::sv2_certificate_error::Expired &e) {
            require_eq(e.not_valid_after, now - 3600, "Expired carries another not_valid_after");
        }
        expect_refused_certificate<sv2::sv2_certificate_error::Expired>(
            [&] { handshake(authority_pub_key, static_priv_key, expired); },
            "initiator accepted an expired certificate"
        );
        expect_error<sv2::sv2_certificate_error::NotYetValid>(
            [&] { sv2::sv2_certificate_check_validity_window(certificate, now - 3600); },
            "certificate passed the validity window check before its start"
        );

        // A certificate of a version the crate does not know is refused before its signature
        // is looked at.
        auto other_version = certificate;
        other_version[0] ^= 1;
        try {
            sv2::sv2_certificate_verify(other_version, static_pub_key, authority_pub_key);
            throw std::runtime_error("a certificate of another version verified");
        } catch (const sv2::sv2_certificate_error::UnsupportedVersion &e) {
            require_eq(e.version, uint16_t{1}, "UnsupportedVersion carries another version");
        }
        expect_refused_certificate<sv2::sv2_certificate_error::UnsupportedVersion>(
            [&] { handshake(authority_pub_key, static_priv_key, other_version); },
            "initiator accepted a certificate of another version"
        );

        // A validity window that ends before it starts holds no time at all.
        const auto empty = sv2::sv2_certificate_sign(
            authority_private_key(), static_pub_key, now + 60, now - 60
        );
        expect_error<sv2::sv2_certificate_error::EmptyValidityWindow>(
            [&] { sv2::sv2_certificate_check_validity_window(empty, now); },
            "an empty validity window passed the check"
        );

        // The initiator names these reasons too.
        const auto not_yet = sv2::sv2_certificate_sign(
            authority_private_key(), static_pub_key, now + 3600, now + 7200
        );
        expect_refused_certificate<sv2::sv2_certificate_error::EmptyValidityWindow>(
            [&] { handshake(authority_pub_key, static_priv_key, empty); },
            "initiator accepted a certificate with an empty validity window"
        );
        expect_refused_certificate<sv2::sv2_certificate_error::NotYetValid>(
            [&] { handshake(authority_pub_key, static_priv_key, not_yet); },
            "initiator accepted a certificate that is not valid yet"
        );

        // Arguments that cannot be read.
        expect_error<sv2::sv2_codec_error::BadCertificate>(
            [&] {
                (void)sv2::Sv2CodecState::new_responder(
                    static_priv_key,
                    std::vector<uint8_t>(certificate.begin(), certificate.end() - 1)
                );
            },
            "new_responder accepted a short certificate"
        );
        expect_error<sv2::sv2_certificate_error::BadKey>(
            [&] {
                (void)sv2::sv2_certificate_sign(
                    std::vector<uint8_t>{1, 2, 3}, static_pub_key, now, now + 1
                );
            },
            "sv2_certificate_sign accepted a short authority key"
        );

        // The handshake messages are as long as the constants say.
        const auto constants = sv2::sv2_codec_constants();
        {
            auto initiator = sv2::Sv2CodecState::new_initiator(authority_pub_key);
            auto responder = sv2::Sv2CodecState::new_responder(static_priv_key, certificate);
            const auto step_0 = initiator->step_0();
            require(
                constants.responder_expected_message_size == step_0.size(),
                "the message of step_0 is not as long as a responder expects"
            );
            const auto step_1 = responder->step_1(step_0);
            require(
                constants.initiator_sent_expected_message_size == step_1.size(),
                "the message of step_1 is not as long as an initiator expects"
            );
        }

        // An initiator given the time checks the certificate at that time.
        const auto at = handshake_at(authority_pub_key, static_priv_key, expired, now - 5400);
        require(
            at.initiator->handshake_complete(),
            "handshake at a time inside the window of the certificate did not complete"
        );
        require(
            at.accepted.certificate == expired,
            "the certificate accepted at a given time is not the one the responder presented"
        );
        expect_refused_certificate<sv2::sv2_certificate_error::Expired>(
            [&] { handshake_at(authority_pub_key, static_priv_key, certificate, now + 7200); },
            "initiator accepted a certificate that is expired at the time given"
        );
        expect_refused_certificate<sv2::sv2_certificate_error::NotYetValid>(
            [&] { handshake_at(authority_pub_key, static_priv_key, certificate, now - 3600); },
            "initiator accepted a certificate that is not valid yet at the time given"
        );

        // An encoder and a decoder of a given capacity work as the default ones do.
        const auto success = make_setup_connection_success_message(2, 0);
        for (const uint64_t capacity : {uint64_t{0}, uint64_t{16}, uint64_t{1} << 20}) {
            auto encoder = sv2::Sv2Encoder::with_capacity(capacity);
            auto decoder = sv2::Sv2Decoder::with_capacity(capacity);
            const auto frame = encoder->encode(success, at.initiator);
            std::size_t offset = 0;
            while (true) {
                const std::size_t size = decoder->buffer_size();
                require(offset + size <= frame.size(), "the decoder asked for more than the frame");
                const std::vector<uint8_t> chunk(
                    frame.begin() + static_cast<std::ptrdiff_t>(offset),
                    frame.begin() + static_cast<std::ptrdiff_t>(offset + size)
                );
                offset += size;
                try {
                    const auto decoded = decoder->try_decode(chunk, at.responder);
                    require(
                        offset == frame.size() &&
                            is_variant<sv2::Sv2Message::kSetupConnectionSuccess>(decoded) &&
                            get_setup_connection_success(decoded).used_version == 2,
                        "an encoder and a decoder of a given capacity did not round trip a message"
                    );
                    break;
                } catch (const sv2::sv2_codec_error::MissingBytes &) {
                    continue;
                }
            }
        }
        expect_error<sv2::sv2_codec_error::InvalidCapacity>(
            [&] { (void)sv2::Sv2Encoder::with_capacity(std::numeric_limits<uint64_t>::max()); },
            "Sv2Encoder::with_capacity accepted a capacity no allocation can have"
        );
        expect_error<sv2::sv2_codec_error::InvalidCapacity>(
            [&] { (void)sv2::Sv2Decoder::with_capacity(std::numeric_limits<uint64_t>::max()); },
            "Sv2Decoder::with_capacity accepted a capacity no allocation can have"
        );
    });
}
