// The encoder and decoder of frames that are not encrypted, the helpers the message crates have
// next to their messages, and the constants of the crates.

#include <cstdint>
#include <limits>
#include <optional>
#include <string>
#include <utility>
#include <vector>

#include "test_utils.hpp"

namespace {

using Bytes = std::vector<uint8_t>;

// SetupConnectionSuccess(used_version=2, flags=0): a header of extension type 0, message type
// 0x01 and a length of 6, then the payload.
const Bytes SUCCESS_FRAME = {0x00, 0x00, 0x01, 0x06, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00};

template <typename Error, typename Call>
void expect_error(Call call, const std::string &what) {
    try {
        call();
    } catch (const Error &) {
        return;
    }
    throw std::runtime_error(what + ": expected error was not raised");
}

Bytes slice(const Bytes &bytes, std::size_t from, std::size_t to) {
    return Bytes(
        bytes.begin() + static_cast<std::ptrdiff_t>(from), bytes.begin() + static_cast<std::ptrdiff_t>(to)
    );
}

// Feeds `frame` to `decoder` as it asks for it: the message and the rounds it took.
std::pair<sv2::Sv2Message, std::size_t> decode(const std::shared_ptr<sv2::Sv2PlainDecoder> &decoder, const Bytes &frame) {
    using sv2cpp::test::require;
    std::size_t offset = 0;
    std::size_t rounds = 0;
    while (true) {
        const std::size_t size = decoder->buffer_size();
        require(size <= 65535, "the plain decoder asked for more than 65535 bytes");
        require(offset + size <= frame.size(), "the plain decoder asked for more than the frame");
        ++rounds;
        const auto chunk = slice(frame, offset, offset + size);
        offset += size;
        try {
            auto message = decoder->try_decode(chunk);
            require(offset == frame.size(), "the plain decoder left bytes of the frame");
            return {std::move(message), rounds};
        } catch (const sv2::sv2_codec_error::MissingBytes &) {
            continue;
        }
    }
}

sv2::SetupConnection setup_connection(
    uint16_t min_version = 2, uint16_t max_version = 2, uint32_t flags = 0, const std::string &vendor = "Test Miner"
) {
    return sv2::SetupConnection{
        .protocol = 0,
        .min_version = min_version,
        .max_version = max_version,
        .flags = flags,
        .endpoint_host = "test.example.com",
        .endpoint_port = 4444,
        .vendor = vendor,
        .hardware_version = "v1.0",
        .firmware = "test-1.0.0",
        .device_id = "test-device",
    };
}

sv2::SetupConnection unprintable() {
    return setup_connection(2, 2, 0, "Min\ner");
}

} // namespace

int main() {
    return sv2cpp::test::run_test("Message utilities test", [] {
        using namespace sv2cpp::test;
        namespace codec_err = sv2::sv2_codec_error;
        namespace message_err = sv2::sv2_message_error;

        // --- the plain encoder and decoder ---

        const auto success = make_setup_connection_success_message(2, 0);
        auto encoder = sv2::Sv2PlainEncoder::init();
        auto decoder = sv2::Sv2PlainDecoder::init();
        const auto frame = encoder->encode(success);
        require(frame == SUCCESS_FRAME, "a plain frame is not its header and its payload");

        require(decoder->buffer_size() == 6, "a new plain decoder does not ask for a header");
        {
            std::optional<std::pair<uint32_t, uint32_t>> sizes;
            try {
                (void)decoder->try_decode(slice(frame, 0, 5));
            } catch (const codec_err::InvalidDataSize &e) {
                sizes = {e.expected, e.actual};
            }
            require(sizes.has_value(), "data shorter than asked for: expected error was not raised");
            require(
                sizes->first == 6 && sizes->second == 5,
                "the refusal of data of another size does not carry the sizes"
            );
        }
        expect_error<codec_err::MissingBytes>([&] { (void)decoder->try_decode({}); }, "no data");
        expect_error<codec_err::MissingBytes>(
            [&] { (void)decoder->try_decode(slice(frame, 0, 6)); }, "header of a frame with a payload"
        );
        require(decoder->buffer_size() == 6, "the plain decoder does not ask for the payload");
        {
            const auto decoded = decoder->try_decode(slice(frame, 6, frame.size()));
            require(
                is_variant<sv2::Sv2Message::kSetupConnectionSuccess>(decoded) &&
                    get_setup_connection_success(decoded).used_version == 2,
                "a message did not round trip plain"
            );
        }
        require(decoder->buffer_size() == 6, "the plain decoder does not ask for the next header");

        // frames that are not a message: the decoder goes on with the next frame
        expect_error<codec_err::FailedToDecodeFrame>(
            [&] { (void)decoder->try_decode({0x00, 0x00, 0xff, 0x00, 0x00, 0x00}); },
            "frame of a message type no subprotocol has"
        );
        {
            std::optional<uint16_t> extension_type;
            try {
                (void)decoder->try_decode({0x77, 0xf7, 0x01, 0x00, 0x00, 0x00});
            } catch (const codec_err::UnknownExtension &e) {
                extension_type = e.extension_type;
            }
            require(
                extension_type.has_value(),
                "frame of an extension the crates do not know: expected error was not raised"
            );
            require(*extension_type == 0x7777, "the refusal of an unknown extension does not carry its type");
        }
        {
            auto wrong_bit = frame;
            wrong_bit[0] = 0x00;
            wrong_bit[1] = 0x80;
            expect_error<codec_err::MissingBytes>(
                [&] { (void)decoder->try_decode(slice(wrong_bit, 0, 6)); }, "header with the wrong channel_msg bit"
            );
            expect_error<codec_err::FailedToDecodeFrame>(
                [&] { (void)decoder->try_decode(slice(wrong_bit, 6, wrong_bit.size())); },
                "frame with a channel_msg bit its message type does not have"
            );
        }
        {
            const auto [decoded, rounds] = decode(decoder, frame);
            require(
                is_variant<sv2::Sv2Message::kSetupConnectionSuccess>(decoded) && rounds == 2,
                "the plain decoder did not go on after the frames it refused"
            );
        }

        // a frame longer than a chunk is read a chunk at a time
        {
            const auto transaction = repeated_byte(0xab, 200'000);
            const auto long_frame = encoder->encode(
                sv2::Sv2Message(sv2::Sv2Message::kRequestTransactionDataSuccess{
                    .message = sv2::RequestTransactionDataSuccess{
                        .template_id = 1,
                        .excess_data = {},
                        .transaction_list = {transaction},
                    },
                })
            );
            const auto [decoded, rounds] = decode(decoder, long_frame);
            require(rounds == 5, "a plain frame of 200000 bytes was not read in a header and four chunks");
            require(
                get_variant<sv2::Sv2Message::kRequestTransactionDataSuccess>(decoded, "RequestTransactionDataSuccess")
                        .message.transaction_list == std::vector<Bytes>{transaction},
                "a plain frame longer than a chunk did not round trip"
            );
        }

        // messages the crates refuse to encode: the encoder goes on with the next message
        {
            bool refused = false;
            try {
                (void)encoder->encode(sv2::Sv2Message(sv2::Sv2Message::kSetupConnection{.message = unprintable()}));
            } catch (const codec_err::Sv2MessagesError &e) {
                refused = true;
                require(
                    dynamic_cast<const message_err::FailedToSerializeString *>(e.error.get()) != nullptr,
                    "string with a control character: another reason"
                );
            }
            require(refused, "string with a control character: expected error was not raised");
        }
        expect_error<codec_err::FailedToConvertMessageToFrame>(
            [&] {
                (void)encoder->encode(
                    sv2::Sv2Message(sv2::Sv2Message::kUpdateChannel{
                        .message = sv2::UpdateChannel{
                            .channel_id = 1,
                            .nominal_hash_rate = std::numeric_limits<float>::quiet_NaN(),
                            .max_target = repeated_byte(0xff, 32),
                        },
                    })
                );
            },
            "nominal hash rate that is not a number"
        );
        require(
            encoder->encode(success) == SUCCESS_FRAME, "the plain encoder did not go on after the messages it refused"
        );

        // --- the flags of SetupConnection ---

        require(sv2::sv2_has_requires_std_job(1), "REQUIRES_STANDARD_JOBS is not bit 0");
        require(!sv2::sv2_has_requires_std_job(6), "REQUIRES_STANDARD_JOBS is read from another bit");
        require(sv2::sv2_has_work_selection(2), "REQUIRES_WORK_SELECTION is not bit 1");
        require(!sv2::sv2_has_work_selection(5), "REQUIRES_WORK_SELECTION is read from another bit");
        require(sv2::sv2_has_version_rolling(4), "REQUIRES_VERSION_ROLLING is not bit 2");
        require(!sv2::sv2_has_version_rolling(3), "REQUIRES_VERSION_ROLLING is read from another bit");
        require(sv2::sv2_has_declare_tx_data(1), "DECLARE_TX_DATA is not bit 0");
        require(!sv2::sv2_has_declare_tx_data(6), "DECLARE_TX_DATA is read from another bit");

        require(sv2::sv2_setup_connection_check_flags(0, 2, 2), "mining: work selection on both sides");
        require(!sv2::sv2_setup_connection_check_flags(0, 2, 0), "mining: work selection on the available side only");
        require(sv2::sv2_setup_connection_check_flags(0, 4, 4), "mining: version rolling on both sides");
        require(!sv2::sv2_setup_connection_check_flags(0, 4, 0), "mining: version rolling on the available side only");
        require(sv2::sv2_setup_connection_check_flags(0, 1, 0), "mining: standard jobs on the available side only");
        require(sv2::sv2_setup_connection_check_flags(0, 0, 6), "mining: flags on the required side only");
        require(sv2::sv2_setup_connection_check_flags(1, 1, 1), "job declaration: bit 0 on both sides");
        require(!sv2::sv2_setup_connection_check_flags(1, 1, 0), "job declaration: bit 0 on the available side only");
        require(sv2::sv2_setup_connection_check_flags(1, 0, 1), "job declaration: bit 0 on the required side only");
        require(!sv2::sv2_setup_connection_check_flags(2, 0, 0), "template distribution has no flags");
        require(
            !sv2::sv2_setup_connection_check_flags(0x7f, 0, 0), "a protocol the crate has no name for has no flags"
        );

        // --- the helpers of SetupConnection ---

        require(
            sv2::sv2_setup_connection_get_version(setup_connection(2, 2), 2, 2) == std::optional<uint16_t>(2),
            "version of two equal ranges"
        );
        require(
            sv2::sv2_setup_connection_get_version(setup_connection(2, 4), 3, 3) == std::optional<uint16_t>(3),
            "version of a range inside the message's"
        );
        require(
            sv2::sv2_setup_connection_get_version(setup_connection(2, 4), 1, 6) == std::optional<uint16_t>(4),
            "version of a range around the message's"
        );
        require(
            !sv2::sv2_setup_connection_get_version(setup_connection(2, 4), 5, 6).has_value(),
            "version of a range above the message's"
        );
        require(
            !sv2::sv2_setup_connection_get_version(setup_connection(2, 4), 1, 1).has_value(),
            "version of a range below the message's"
        );
        expect_error<message_err::FailedToSerializeString>(
            [&] { (void)sv2::sv2_setup_connection_get_version(unprintable(), 2, 2); },
            "version of a message with a string no message can carry"
        );

        require(
            !sv2::sv2_setup_connection_requires_standard_job(setup_connection(2, 2, 6)),
            "standard jobs without the flag"
        );
        require(
            sv2::sv2_setup_connection_requires_standard_job(setup_connection(2, 2, 1)), "standard jobs with the flag"
        );
        expect_error<message_err::FailedToSerializeString>(
            [&] { (void)sv2::sv2_setup_connection_requires_standard_job(unprintable()); },
            "standard jobs of a message with a string no message can carry"
        );

        {
            const auto flagged = sv2::sv2_setup_connection_set_requires_standard_job(setup_connection(2, 2, 4));
            require(flagged.flags == 5, "set_requires_standard_job does not add bit 0 to the flags");
            require(
                flagged.endpoint_host == "test.example.com" && flagged.max_version == 2,
                "set_requires_standard_job changed another field"
            );
        }
        expect_error<message_err::FailedToSerializeString>(
            [&] { (void)sv2::sv2_setup_connection_set_requires_standard_job(unprintable()); },
            "set_requires_standard_job on a message with a string no message can carry"
        );
        {
            const auto flagged = sv2::sv2_setup_connection_allow_full_template_mode(setup_connection(2, 2, 4));
            require(flagged.flags == 5, "allow_full_template_mode does not add bit 0 to the flags");
            require(
                flagged.endpoint_host == "test.example.com" && flagged.max_version == 2,
                "allow_full_template_mode changed another field"
            );
        }
        expect_error<message_err::FailedToSerializeString>(
            [&] { (void)sv2::sv2_setup_connection_allow_full_template_mode(unprintable()); },
            "allow_full_template_mode on a message with a string no message can carry"
        );

        // --- the constructors of OpenMiningChannelError ---

        {
            const auto error = sv2::sv2_open_mining_channel_error_new_max_target_out_of_range(7);
            require(
                error.request_id == 7 && error.error_code == "max-target-out-of-range",
                "OpenMiningChannelError for a max target out of range"
            );
        }
        {
            const auto error = sv2::sv2_open_mining_channel_error_unsupported_extranonce_size(8);
            require(
                error.request_id == 8 && error.error_code == "unsupported-min-extranonce-size",
                "OpenMiningChannelError for an unsupported extranonce size"
            );
        }
        {
            const auto error = sv2::sv2_open_mining_channel_error_new_unknown_user(9);
            require(
                error.request_id == 9 && error.error_code == "unknown-user",
                "OpenMiningChannelError for an unknown user"
            );
        }

        // --- the constants, against the values the crate sources have ---

        const auto ch = sv2::sv2_channels_constants();
        const auto common = sv2::sv2_common_messages_constants();
        const auto mining = sv2::sv2_mining_constants();
        const auto tdp = sv2::sv2_template_distribution_constants();
        const auto jdp = sv2::sv2_job_declaration_constants();
        require(ch.version_rolling_mask == 0x1fffffe0, "channels_sv2::VERSION_ROLLING_MASK");
        require(ch.max_future_block_time == 7200, "channels_sv2::MAX_FUTURE_BLOCK_TIME");
        require(ch.max_script_sig_size == 100, "channels_sv2::MAX_SCRIPT_SIG_SIZE");
        require(ch.worst_case_tip_minutes == 600, "channels_sv2::WORST_CASE_TIP_MINUTES");
        require(ch.past_prev_hashes == 3, "channels_sv2::PAST_PREV_HASHES");
        require(ch.seen_shares_margin == 2, "channels_sv2::SEEN_SHARES_MARGIN");
        require(ch.min_seen_shares_cap == 4096, "channels_sv2::MIN_SEEN_SHARES_CAP");
        require(ch.max_seen_shares_cap == 1048576, "channels_sv2::MAX_SEEN_SHARES_CAP");
        require(ch.max_extranonce_len == 32, "channels_sv2::MAX_EXTRANONCE_LEN");
        require(ch.max_future_jobs == 16, "channels_sv2::client::MAX_FUTURE_JOBS");
        require(ch.max_past_jobs == 16, "channels_sv2::client::MAX_PAST_JOBS");
        require(ch.max_seen_shares == 4096, "channels_sv2::client::MAX_SEEN_SHARES");
        require(ch.unknown_error_code == "unknown", "channels_sv2::client::share_accounting::UNKNOWN_ERROR_CODE");
        require(ch.max_coinbase_prefix_size == 8, "channels_sv2::server::jobs::factory::MAX_COINBASE_PREFIX_SIZE");
        require(common.sv2_mining_protocol_discriminant == 0, "common_messages_sv2::SV2_MINING_PROTOCOL_DISCRIMINANT");
        require(common.sv2_job_declaration_protocol_discriminant == 1, "common_messages_sv2::SV2_JOB_DECLARATION_PROTOCOL_DISCRIMINANT");
        require(common.sv2_template_distribution_protocol_discriminant == 2, "common_messages_sv2::SV2_TEMPLATE_DISTRIBUTION_PROTOCOL_DISCRIMINANT");
        require(common.message_type_setup_connection == 0x00, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION");
        require(common.message_type_setup_connection_success == 0x01, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS");
        require(common.message_type_setup_connection_error == 0x02, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_ERROR");
        require(common.message_type_channel_endpoint_changed == 0x03, "common_messages_sv2::MESSAGE_TYPE_CHANNEL_ENDPOINT_CHANGED");
        require(common.message_type_reconnect == 0x04, "common_messages_sv2::MESSAGE_TYPE_RECONNECT");
        require(common.error_code_setup_connection_unsupported_feature_flags == "unsupported-feature-flags", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_FEATURE_FLAGS");
        require(common.error_code_setup_connection_unsupported_protocol == "unsupported-protocol", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_PROTOCOL");
        require(common.error_code_setup_connection_missing_declare_tx_data_flag == "missing-declare-tx-data-flag", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_MISSING_DECLARE_TX_DATA_FLAG");
        require(common.error_code_setup_connection_protocol_version_mismatch == "protocol-version-mismatch", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_PROTOCOL_VERSION_MISMATCH");
        require(mining.message_type_open_standard_mining_channel == 0x10, "mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL");
        require(mining.message_type_open_standard_mining_channel_success == 0x11, "mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS");
        require(mining.message_type_open_mining_channel_error == 0x12, "mining_sv2::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR");
        require(mining.message_type_open_extended_mining_channel == 0x13, "mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL");
        require(mining.message_type_open_extended_mining_channel_success == 0x14, "mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS");
        require(mining.message_type_new_mining_job == 0x15, "mining_sv2::MESSAGE_TYPE_NEW_MINING_JOB");
        require(mining.message_type_update_channel == 0x16, "mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL");
        require(mining.message_type_update_channel_error == 0x17, "mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL_ERROR");
        require(mining.message_type_close_channel == 0x18, "mining_sv2::MESSAGE_TYPE_CLOSE_CHANNEL");
        require(mining.message_type_set_extranonce_prefix == 0x19, "mining_sv2::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX");
        require(mining.message_type_submit_shares_standard == 0x1a, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD");
        require(mining.message_type_submit_shares_extended == 0x1b, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED");
        require(mining.message_type_submit_shares_success == 0x1c, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS");
        require(mining.message_type_submit_shares_error == 0x1d, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_ERROR");
        require(mining.message_type_new_extended_mining_job == 0x1f, "mining_sv2::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB");
        require(mining.message_type_mining_set_new_prev_hash == 0x20, "mining_sv2::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH");
        require(mining.message_type_set_target == 0x21, "mining_sv2::MESSAGE_TYPE_SET_TARGET");
        require(mining.message_type_set_custom_mining_job == 0x22, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB");
        require(mining.message_type_set_custom_mining_job_success == 0x23, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_SUCCESS");
        require(mining.message_type_set_custom_mining_job_error == 0x24, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_ERROR");
        require(mining.message_type_set_group_channel == 0x25, "mining_sv2::MESSAGE_TYPE_SET_GROUP_CHANNEL");
        require(mining.error_code_open_mining_channel_standard_channels_not_supported_for_custom_work == "standard-channels-not-supported-for-custom-work", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_STANDARD_CHANNELS_NOT_SUPPORTED_FOR_CUSTOM_WORK");
        require(mining.error_code_open_mining_channel_extended_channels_not_supported_for_standard_jobs == "extended-channels-not-supported-for-standard-jobs", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_EXTENDED_CHANNELS_NOT_SUPPORTED_FOR_STANDARD_JOBS");
        require(mining.error_code_open_mining_channel_channel_capacity_exhausted == "channel-capacity-exhausted", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_CHANNEL_CAPACITY_EXHAUSTED");
        require(mining.error_code_open_mining_channel_invalid_user_identity == "invalid-user-identity", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_USER_IDENTITY");
        require(mining.error_code_open_mining_channel_invalid_nominal_hashrate == "invalid-nominal-hashrate", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_NOMINAL_HASHRATE");
        require(mining.error_code_open_mining_channel_min_extranonce_size_too_large == "min-extranonce-size-too-large", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE");
        require(mining.error_code_open_mining_channel_max_target_out_of_range == "max-target-out-of-range", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MAX_TARGET_OUT_OF_RANGE");
        require(mining.error_code_open_mining_channel_unsupported_min_extranonce_size == "unsupported-min-extranonce-size", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNSUPPORTED_MIN_EXTRANONCE_SIZE");
        require(mining.error_code_open_mining_channel_unknown_user == "unknown-user", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNKNOWN_USER");
        require(mining.error_code_update_channel_invalid_nominal_hashrate == "invalid-nominal-hashrate", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_NOMINAL_HASHRATE");
        require(mining.error_code_update_channel_max_target_out_of_range == "max-target-out-of-range", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_MAX_TARGET_OUT_OF_RANGE");
        require(mining.error_code_update_channel_invalid_channel_id == "invalid-channel-id", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_CHANNEL_ID");
        require(mining.error_code_submit_shares_invalid_channel_id == "invalid-channel-id", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID");
        require(mining.error_code_submit_shares_invalid_share == "invalid-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_SHARE");
        require(mining.error_code_submit_shares_stale_share == "stale-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_STALE_SHARE");
        require(mining.error_code_submit_shares_invalid_job_id == "invalid-job-id", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_JOB_ID");
        require(mining.error_code_submit_shares_difficulty_too_low == "difficulty-too-low", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_DIFFICULTY_TOO_LOW");
        require(mining.error_code_submit_shares_duplicate_share == "duplicate-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE");
        require(mining.error_code_submit_shares_bad_extranonce_size == "bad-extranonce-size", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_BAD_EXTRANONCE_SIZE");
        require(mining.error_code_version_rolling_not_allowed == "version-rolling-not-allowed", "mining_sv2::ERROR_CODE_VERSION_ROLLING_NOT_ALLOWED");
        require(mining.error_code_submit_shares_invalid_non_rollable_version_bit == "invalid-non-rollable-version-bit", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT");
        require(mining.error_code_set_custom_mining_job_jd_not_supported == "jd-not-supported", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JD_NOT_SUPPORTED");
        require(mining.error_code_set_custom_mining_job_invalid_channel_id == "invalid-channel-id", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_CHANNEL_ID");
        require(mining.error_code_set_custom_mining_job_invalid_mining_job_token == "invalid-mining-job-token", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MINING_JOB_TOKEN");
        require(mining.error_code_set_custom_mining_job_job_not_yet_validated == "job-not-yet-validated", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JOB_NOT_YET_VALIDATED");
        require(mining.error_code_set_custom_mining_job_stale_chain_tip == "stale-chain-tip", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_STALE_CHAIN_TIP");
        require(mining.error_code_set_custom_mining_job_invalid_ntime_start == "invalid-ntime-start", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NTIME_START");
        require(mining.error_code_set_custom_mining_job_invalid_nbits == "invalid-nbits", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NBITS");
        require(mining.error_code_set_custom_mining_job_invalid_version == "invalid-version", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_VERSION");
        require(mining.error_code_set_custom_mining_job_invalid_coinbase_tx == "invalid-coinbase-tx", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX");
        require(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_version == "invalid-coinbase-tx-version", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_VERSION");
        require(mining.error_code_set_custom_mining_job_invalid_coinbase_prefix == "invalid-coinbase-prefix", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_PREFIX");
        require(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_input_n_sequence == "invalid-coinbase-tx-input-n-sequence", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_INPUT_N_SEQUENCE");
        require(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_outputs == "invalid-coinbase-tx-outputs", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_OUTPUTS");
        require(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_locktime == "invalid-coinbase-tx-locktime", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_LOCKTIME");
        require(mining.error_code_set_custom_mining_job_invalid_merkle_path == "invalid-merkle-path", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MERKLE_PATH");
        require(tdp.message_type_coinbase_output_constraints == 0x70, "template_distribution_sv2::MESSAGE_TYPE_COINBASE_OUTPUT_CONSTRAINTS");
        require(tdp.message_type_new_template == 0x71, "template_distribution_sv2::MESSAGE_TYPE_NEW_TEMPLATE");
        require(tdp.message_type_set_new_prev_hash == 0x72, "template_distribution_sv2::MESSAGE_TYPE_SET_NEW_PREV_HASH");
        require(tdp.message_type_request_transaction_data == 0x73, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA");
        require(tdp.message_type_request_transaction_data_success == 0x74, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_SUCCESS");
        require(tdp.message_type_request_transaction_data_error == 0x75, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_ERROR");
        require(tdp.message_type_submit_solution == 0x76, "template_distribution_sv2::MESSAGE_TYPE_SUBMIT_SOLUTION");
        require(tdp.error_code_request_transaction_data_stale_template_id == "stale-template-id", "template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_STALE_TEMPLATE_ID");
        require(tdp.error_code_request_transaction_data_template_id_not_found == "template-id-not-found", "template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_TEMPLATE_ID_NOT_FOUND");
        require(jdp.message_type_allocate_mining_job_token == 0x50, "job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN");
        require(jdp.message_type_allocate_mining_job_token_success == 0x51, "job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN_SUCCESS");
        require(jdp.message_type_provide_missing_transactions == 0x55, "job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS");
        require(jdp.message_type_provide_missing_transactions_success == 0x56, "job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS_SUCCESS");
        require(jdp.message_type_declare_mining_job == 0x57, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB");
        require(jdp.message_type_declare_mining_job_success == 0x58, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_SUCCESS");
        require(jdp.message_type_declare_mining_job_error == 0x59, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_ERROR");
        require(jdp.message_type_push_solution == 0x60, "job_declaration_sv2::MESSAGE_TYPE_PUSH_SOLUTION");
        require(jdp.error_code_declare_mining_job_invalid_mining_job_token == "invalid-mining-job-token", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN");
        require(jdp.error_code_declare_mining_job_missing_txs == "missing-txs", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_MISSING_TXS");
        require(jdp.error_code_declare_mining_job_invalid_coinbase_tx == "invalid-coinbase-tx", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX");
        require(jdp.error_code_declare_mining_job_invalid_coinbase_tx_input == "invalid-coinbase-tx-input", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX_INPUT");
        require(jdp.error_code_declare_mining_job_internal_error == "internal-error", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INTERNAL_ERROR");
        require(jdp.error_code_declare_mining_job_stale_chain_tip == "stale-chain-tip", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_STALE_CHAIN_TIP");
        require(jdp.error_code_declare_mining_job_invalid_job == "invalid-job", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB");
    });
}
