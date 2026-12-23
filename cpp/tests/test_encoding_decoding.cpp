#include <algorithm>
#include <cstdint>
#include <functional>
#include <iostream>
#include <optional>
#include <stdexcept>
#include <string>
#include <utility>
#include <vector>

#include "test_utils.hpp"

int main() {
    return sv2cpp::test::run_test("Encoding/decoding test", [] {
        using namespace sv2cpp::test;

        const auto handshake = complete_handshake();

        const auto setup_message = make_setup_connection_message(
            "test.example.com",
            4444
        );

        const auto decoded_setup_message = encode_then_decode(
            setup_message,
            handshake.initiator,
            handshake.responder
        );

        const auto &decoded_setup_connection = get_setup_connection(decoded_setup_message);

        require_eq(
            decoded_setup_connection.endpoint_host,
            std::string("test.example.com"),
            "decoded SetupConnection endpoint_host did not match encoded message"
        );
        require_eq(
            decoded_setup_connection.endpoint_port,
            static_cast<uint16_t>(4444),
            "decoded SetupConnection endpoint_port did not match encoded message"
        );
        require_eq(
            decoded_setup_connection.vendor,
            std::string("Test Miner"),
            "decoded SetupConnection vendor did not match encoded message"
        );
        require_eq(
            decoded_setup_connection.hardware_version,
            std::string("v1.0"),
            "decoded SetupConnection hardware_version did not match encoded message"
        );
        require_eq(
            decoded_setup_connection.firmware,
            std::string("test-1.0.0"),
            "decoded SetupConnection firmware did not match encoded message"
        );
        require_eq(
            decoded_setup_connection.device_id,
            std::string("test-device"),
            "decoded SetupConnection device_id did not match encoded message"
        );

        const auto success_message = make_setup_connection_success_message(
            decoded_setup_connection.max_version,
            decoded_setup_connection.flags
        );

        const auto decoded_success_message = encode_then_decode(
            success_message,
            handshake.responder,
            handshake.initiator
        );

        const auto &decoded_success = get_setup_connection_success(decoded_success_message);

        require_eq(
            decoded_success.used_version,
            static_cast<uint16_t>(2),
            "decoded SetupConnectionSuccess used_version did not match encoded message"
        );
        require_eq(
            decoded_success.flags,
            0U,
            "decoded SetupConnectionSuccess flags did not match encoded message"
        );

        auto encoder = sv2::Sv2Encoder::init();
        const auto encoded_frame = encoder->encode(setup_message, handshake.initiator);

        require(
            !encoded_frame.empty(),
            "encoding SetupConnection produced an empty frame"
        );

        const auto decoded_from_stream = decode_from_stream(
            encoded_frame,
            handshake.responder
        );

        const auto &stream_setup_connection = get_setup_connection(decoded_from_stream);

        require_eq(
            stream_setup_connection.endpoint_host,
            std::string("test.example.com"),
            "stream-style decode did not preserve SetupConnection endpoint_host"
        );

        // A frame fed a few bytes at a time, as reads that return fewer bytes than asked for.
        namespace codec_err = sv2::sv2_codec_error;
        const auto slice = [](const std::vector<uint8_t> &bytes, std::size_t from, std::size_t to) {
            return std::vector<uint8_t>(
                bytes.begin() + static_cast<std::ptrdiff_t>(from), bytes.begin() + static_cast<std::ptrdiff_t>(to)
            );
        };
        const auto expect_missing_bytes = [](const std::function<void()> &call, const std::string &what) {
            try {
                call();
            } catch (const codec_err::MissingBytes &) {
                return;
            }
            throw std::runtime_error(what + ": expected error was not raised");
        };
        auto decoder = sv2::Sv2Decoder::init();
        const auto frame = encoder->encode(setup_message, handshake.initiator);
        const uint32_t header = decoder->buffer_size();
        require(4 < header && header < frame.size(), "the decoder does not ask for an encrypted header");
        {
            std::optional<std::pair<uint32_t, uint32_t>> sizes;
            try {
                (void)decoder->try_decode(slice(frame, 0, header + 1), handshake.responder);
            } catch (const codec_err::InvalidDataSize &e) {
                sizes = {e.expected, e.actual};
            }
            require(sizes.has_value(), "data longer than asked for: expected error was not raised");
            require(
                sizes->first == header && sizes->second == header + 1,
                "the refusal of data longer than asked for does not carry the sizes"
            );
        }
        require(decoder->buffer_size() == header, "the decoder took data longer than asked for");
        expect_missing_bytes([&] { (void)decoder->try_decode({}, handshake.responder); }, "no data");
        expect_missing_bytes(
            [&] { (void)decoder->try_decode(slice(frame, 0, 1), handshake.responder); }, "first byte of a header"
        );
        require(
            decoder->buffer_size() == header - 1, "the decoder does not ask for the rest of the header after 1 byte"
        );
        expect_missing_bytes(
            [&] { (void)decoder->try_decode(slice(frame, 1, 4), handshake.responder); },
            "three more bytes of a header"
        );
        require(
            decoder->buffer_size() == header - 4, "the decoder does not ask for the rest of the header after 4 bytes"
        );
        std::size_t offset = 4;
        std::optional<sv2::Sv2Message> in_pieces;
        while (!in_pieces.has_value()) {
            const std::size_t size = std::min<std::size_t>(decoder->buffer_size(), 5);
            require(0 < size && size <= frame.size() - offset, "the decoder asked for more than the frame");
            const auto chunk = slice(frame, offset, offset + size);
            offset += size;
            try {
                in_pieces = decoder->try_decode(chunk, handshake.responder);
            } catch (const codec_err::MissingBytes &) {
            }
        }
        require(offset == frame.size(), "the decoder left bytes of the frame fed in pieces");
        {
            const auto &pieces = get_setup_connection(*in_pieces);
            require(
                pieces.endpoint_host == stream_setup_connection.endpoint_host &&
                    pieces.endpoint_port == stream_setup_connection.endpoint_port &&
                    pieces.device_id == stream_setup_connection.device_id,
                "a message fed in pieces did not round trip"
            );
        }
        require(decoder->buffer_size() == header, "the decoder does not ask for the next header after pieces");
    });
}