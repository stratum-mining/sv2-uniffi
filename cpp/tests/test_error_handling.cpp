#include <functional>
#include <iostream>
#include <limits>
#include <optional>
#include <vector>

#include "test_utils.hpp"

int main() {
    return sv2cpp::test::run_test("Error handling test", [] {
        using namespace sv2cpp::test;

        bool invalid_key_failed = false;

        try {
            const std::vector<uint8_t> invalid_key = {
                't', 'o', 'o', '_', 's', 'h', 'o', 'r', 't',
            };

            (void)sv2::Sv2CodecState::new_initiator(invalid_key);
        } catch (const sv2::Sv2CodecError &) {
            invalid_key_failed = true;
        }

        require(
            invalid_key_failed,
            "Sv2CodecState::new_initiator accepted an invalid authority key length"
        );

        bool invalid_responder_private_key_failed = false;

        try {
            const std::vector<uint8_t> invalid_private_key = {
                'b', 'a', 'd', '_', 'p', 'r', 'i', 'v', 'a', 't', 'e',
            };

            (void)sv2::Sv2CodecState::new_responder_with_authority(
                invalid_private_key,
                86400
            );
        } catch (const sv2::sv2_codec_error::BadKey &) {
            invalid_responder_private_key_failed = true;
        }

        require(
            invalid_responder_private_key_failed,
            "Sv2CodecState::new_responder_with_authority accepted an invalid authority private key length"
        );

        bool invalid_handshake_frame_failed = false;

        try {
            auto responder = sv2::Sv2CodecState::new_responder_with_authority(
                authority_private_key(),
                86400
            );

            responder->step_1(std::vector<uint8_t>{0x00, 0x01, 0x02});
        } catch (const sv2::sv2_codec_error::BadInitiatorFrame &) {
            invalid_handshake_frame_failed = true;
        }

        require(
            invalid_handshake_frame_failed,
            "Sv2CodecState::step_1 accepted an invalid handshake frame"
        );

        bool invalid_extended_extranonce_size_failed = false;

        try {
            auto allocator = sv2::Sv2ExtranonceAllocator::init(
                std::vector<uint8_t>{0xff},
                10,
                256,
                0,
                sv2cpp::test::random_seed()
            );

            (void)allocator->allocate_extended(10);
        } catch (const sv2::Sv2ExtranonceAllocatorError &) {
            invalid_extended_extranonce_size_failed = true;
        }

        require(
            invalid_extended_extranonce_size_failed,
            "Sv2ExtranonceAllocator::allocate_extended accepted an invalid rollable size"
        );

        namespace codec_err = sv2::sv2_codec_error;
        const auto expect_codec_error = [](const auto &call, const auto &is_expected, const std::string &what) {
            try {
                call();
            } catch (const sv2::Sv2CodecError &error) {
                require(is_expected(error), what + ": another codec error");
                return;
            }
            throw std::runtime_error(what + ": expected error was not raised");
        };
        const auto is = [](auto variant) {
            return [variant](const sv2::Sv2CodecError &error) {
                return variant(error);
            };
        };
        const auto not_in_transport = is([](const sv2::Sv2CodecError &e) {
            return dynamic_cast<const codec_err::NotInTransportMode *>(&e) != nullptr;
        });
        const auto failed_step_2 = is([](const sv2::Sv2CodecError &e) {
            return dynamic_cast<const codec_err::FailedHandshakeStep2 *>(&e) != nullptr;
        });
        const auto failed_to_decrypt = is([](const sv2::Sv2CodecError &e) {
            return dynamic_cast<const codec_err::FailedToDecryptFrame *>(&e) != nullptr;
        });
        const auto failed_to_convert = is([](const sv2::Sv2CodecError &e) {
            return dynamic_cast<const codec_err::FailedToConvertMessageToFrame *>(&e) != nullptr;
        });

        // Nothing is encoded or read before the handshake is complete.
        {
            auto initiator = sv2::Sv2CodecState::new_initiator(authority_public_key());
            auto encoder = sv2::Sv2Encoder::init();
            auto decoder = sv2::Sv2Decoder::init();
            expect_codec_error(
                [&] { (void)encoder->encode(make_setup_connection_success_message(), initiator); },
                not_in_transport, "encode before the handshake"
            );
            expect_codec_error(
                [&] {
                    (void)decoder->try_decode(repeated_byte(0x00, decoder->buffer_size()), initiator);
                },
                not_in_transport, "try_decode before the handshake"
            );
        }

        // A handshake step that fails ends the handshake: the reply as the responder sent it
        // is refused afterwards.
        {
            auto initiator = sv2::Sv2CodecState::new_initiator(authority_public_key());
            auto responder = sv2::Sv2CodecState::new_responder_with_authority(authority_private_key(), 86400);
            const auto step_1 = responder->step_1(initiator->step_0());
            auto tampered = step_1;
            tampered[100] ^= 1;
            expect_codec_error([&] { (void)initiator->step_2(tampered); }, failed_step_2, "tampered step 2");
            expect_codec_error([&] { (void)initiator->step_2(step_1); }, failed_step_2, "step 2 after a failed one");
            require(!initiator->handshake_complete(), "a failed handshake is complete");
        }

        // A frame that fails to decrypt ends the session for reading: the frame as it was
        // sent is refused afterwards.
        {
            const auto handshake = complete_handshake();
            auto encoder = sv2::Sv2Encoder::init();
            const auto frame = encoder->encode(make_setup_connection_success_message(), handshake.initiator);
            auto tampered = frame;
            tampered[0] ^= 1;
            expect_codec_error(
                [&] { (void)decode_from_stream(tampered, handshake.responder); },
                failed_to_decrypt, "tampered frame"
            );
            expect_codec_error(
                [&] { (void)decode_from_stream(frame, handshake.responder); },
                failed_to_decrypt, "frame after one that failed to decrypt"
            );
        }

        // Messages the crates refuse to encode, on a session that goes on afterwards.
        {
            const auto handshake = complete_handshake();
            auto encoder = sv2::Sv2Encoder::init();
            const auto setup_connection = [](uint8_t protocol, const std::string &vendor) {
                auto message = make_setup_connection();
                message.protocol = protocol;
                message.vendor = vendor;
                return sv2::Sv2Message(sv2::Sv2Message::kSetupConnection{.message = message});
            };
            const auto expect_message_error = [&](
                const sv2::Sv2Message &message, const auto &is_reason, const std::string &what
            ) {
                try {
                    (void)encoder->encode(message, handshake.initiator);
                } catch (const codec_err::Sv2MessagesError &e) {
                    require(is_reason(*e.error), what + ": another reason");
                    return;
                }
                throw std::runtime_error(what + ": message was encoded");
            };
            const auto is_string_error = [](const sv2::Sv2MessageError &e) {
                return dynamic_cast<const sv2::sv2_message_error::FailedToSerializeString *>(&e) != nullptr;
            };
            const auto is_byte_array_error = [](const sv2::Sv2MessageError &e) {
                return dynamic_cast<const sv2::sv2_message_error::FailedToSerializeByteArray *>(&e) != nullptr;
            };
            expect_message_error(setup_connection(0, "Min\ner"), is_string_error, "string with a control character");
            expect_message_error(setup_connection(0, "Min\xc3\xa9r"), is_string_error, "string outside ASCII");
            expect_message_error(
                sv2::Sv2Message(sv2::Sv2Message::kNewExtendedMiningJob{
                    .message = sv2::NewExtendedMiningJob{
                        .channel_id = 0,
                        .job_id = 0,
                        .ntime_start = std::nullopt,
                        .version = 0,
                        .version_rolling_allowed = true,
                        .merkle_path = std::vector<std::vector<uint8_t>>(256, repeated_byte(0x00, 32)),
                        .coinbase_tx_prefix = {},
                        .coinbase_tx_suffix = {},
                    },
                }),
                is_byte_array_error, "sequence longer than its type allows"
            );
            for (const float hashrate : {
                     std::numeric_limits<float>::quiet_NaN(),
                     std::numeric_limits<float>::infinity(),
                     -1.0F,
                     -0.0F,
                 }) {
                expect_codec_error(
                    [&] {
                        (void)encoder->encode(
                            sv2::Sv2Message(sv2::Sv2Message::kUpdateChannel{
                                .message = sv2::UpdateChannel{
                                    .channel_id = 1,
                                    .nominal_hash_rate = hashrate,
                                    .max_target = repeated_byte(0xff, 32),
                                },
                            }),
                            handshake.initiator
                        );
                    },
                    failed_to_convert, "nominal hash rate that is not a hashrate"
                );
            }

            // A protocol the crate has no name for is encoded and decoded as it is.
            const auto decoded = decode_from_stream(
                encoder->encode(setup_connection(0x7f, "Miner"), handshake.initiator), handshake.responder
            );
            require_eq(
                static_cast<int>(get_setup_connection(decoded).protocol), 0x7f,
                "a protocol the crate has no name for did not round trip"
            );
        }

        // A frame longer than a chunk is read a chunk at a time, and the decoder then asks for
        // the next encrypted header.
        {
            const auto handshake = complete_handshake();
            auto encoder = sv2::Sv2Encoder::init();
            const auto transaction = repeated_byte(0xab, 200'000);
            const auto frame = encoder->encode(
                sv2::Sv2Message(sv2::Sv2Message::kRequestTransactionDataSuccess{
                    .message = sv2::RequestTransactionDataSuccess{
                        .template_id = 1,
                        .excess_data = {},
                        .transaction_list = {transaction},
                    },
                }),
                handshake.initiator
            );
            auto decoder = sv2::Sv2Decoder::init();
            std::size_t offset = 0;
            std::size_t rounds = 0;
            std::optional<sv2::Sv2Message> decoded;
            while (!decoded.has_value()) {
                const auto size = decoder->buffer_size();
                require(size >= 1 && size <= 65535, "the decoder asked for more than a chunk");
                require(size <= frame.size() - offset, "the decoder asked for more bytes than the frame holds");
                const std::vector<uint8_t> chunk(
                    frame.begin() + static_cast<std::ptrdiff_t>(offset),
                    frame.begin() + static_cast<std::ptrdiff_t>(offset + size)
                );
                offset += size;
                ++rounds;
                try {
                    decoded = decoder->try_decode(chunk, handshake.responder);
                } catch (const codec_err::MissingBytes &) {
                }
            }
            require(offset == frame.size() && rounds >= 4, "a long frame was not read in several rounds");
            require(
                get_variant<sv2::Sv2Message::kRequestTransactionDataSuccess>(
                    *decoded, "RequestTransactionDataSuccess"
                ).message.transaction_list == std::vector<std::vector<uint8_t>>{transaction},
                "a frame longer than a chunk did not round trip"
            );
            require_eq(decoder->buffer_size(), 22U, "the decoder does not ask for the next header");
        }
    });
}