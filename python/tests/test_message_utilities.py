"""
Message utility tests for sv2-uniffi.

The encoder and decoder of frames that are not encrypted, the helpers the message crates have
next to their messages, and the constants of the crates.
"""

import math
import traceback

# SetupConnectionSuccess(used_version=2, flags=0): a header of extension type 0, message type
# 0x01 and a length of 6, then the payload
SUCCESS_FRAME = bytes.fromhex("000001060000" "0200" "00000000")


def _expect(error, call, what):
    try:
        call()
    except error as e:
        return e
    raise Exception(f"{what}: expected {error.__name__}")


def _check(condition, what):
    if not condition:
        raise Exception(what)


def _decode(decoder, frame):
    """Feeds `frame` to `decoder` as it asks for it: the message and the rounds it took."""
    from sv2 import Sv2CodecError

    offset = 0
    rounds = 0
    while True:
        size = decoder.buffer_size()
        _check(size <= 65535, "the plain decoder asked for more than 65535 bytes")
        _check(offset + size <= len(frame), "the plain decoder asked for more than the frame")
        rounds += 1
        chunk = frame[offset:offset + size]
        offset += size
        try:
            message = decoder.try_decode(chunk)
        except Sv2CodecError.MissingBytes:
            continue
        _check(offset == len(frame), "the plain decoder left bytes of the frame")
        return message, rounds


def _setup_connection(min_version=2, max_version=2, flags=0, vendor="Test Miner"):
    from sv2 import SetupConnection

    return SetupConnection(
        protocol=0,
        min_version=min_version,
        max_version=max_version,
        flags=flags,
        endpoint_host="test.example.com",
        endpoint_port=4444,
        vendor=vendor,
        hardware_version="v1.0",
        firmware="test-1.0.0",
        device_id="test-device",
    )


def test_message_utilities():
    try:
        from sv2 import (
            RequestTransactionDataSuccess,
            SetupConnectionSuccess,
            Sv2CodecError,
            Sv2Message,
            Sv2MessageError,
            Sv2PlainDecoder,
            Sv2PlainEncoder,
            Sv2UserIdentity,
            Sv2UserIdentityError,
            UpdateChannel,
            sv2_channels_constants,
            sv2_common_messages_constants,
            sv2_extensions_constants,
            sv2_has_declare_tx_data,
            sv2_has_requires_std_job,
            sv2_has_version_rolling,
            sv2_has_work_selection,
            sv2_job_declaration_constants,
            sv2_mining_constants,
            sv2_open_mining_channel_error_new_max_target_out_of_range,
            sv2_open_mining_channel_error_new_unknown_user,
            sv2_open_mining_channel_error_unsupported_extranonce_size,
            sv2_setup_connection_allow_full_template_mode,
            sv2_setup_connection_check_flags,
            sv2_setup_connection_get_version,
            sv2_setup_connection_requires_standard_job,
            sv2_setup_connection_set_requires_standard_job,
            sv2_template_distribution_constants,
        )

        # --- the plain encoder and decoder ---

        success = Sv2Message.SETUP_CONNECTION_SUCCESS(SetupConnectionSuccess(used_version=2, flags=0))
        encoder = Sv2PlainEncoder()
        decoder = Sv2PlainDecoder()
        frame = encoder.encode(success)
        _check(frame == SUCCESS_FRAME, "a plain frame is not its header and its payload")

        _check(decoder.buffer_size() == 6, "a new plain decoder does not ask for a header")
        e = _expect(Sv2CodecError.InvalidDataSize, lambda: decoder.try_decode(frame[:7]), "data longer than asked for")
        _check(e.expected == 6 and e.actual == 7, "the refusal of data longer than asked for does not carry the sizes")
        _check(decoder.buffer_size() == 6, "the plain decoder took data longer than asked for")
        _expect(Sv2CodecError.MissingBytes, lambda: decoder.try_decode(b""), "no data")
        _expect(Sv2CodecError.MissingBytes, lambda: decoder.try_decode(frame[:6]), "header of a frame with a payload")
        _check(decoder.buffer_size() == 6, "the plain decoder does not ask for the payload")
        decoded = decoder.try_decode(frame[6:])
        _check(
            decoded.is_SETUP_CONNECTION_SUCCESS() and decoded.message.used_version == 2,
            "a message did not round trip plain",
        )
        _check(decoder.buffer_size() == 6, "the plain decoder does not ask for the next header")

        # a frame fed a few bytes at a time, as reads that return fewer bytes than asked for
        _expect(Sv2CodecError.MissingBytes, lambda: decoder.try_decode(frame[:1]), "first byte of a header")
        _check(decoder.buffer_size() == 5, "the plain decoder does not ask for the rest of the header after 1 byte")
        _expect(Sv2CodecError.MissingBytes, lambda: decoder.try_decode(frame[1:4]), "three more bytes of a header")
        _check(decoder.buffer_size() == 2, "the plain decoder does not ask for the rest of the header after 4 bytes")
        offset = 4
        decoded = None
        while decoded is None:
            size = min(decoder.buffer_size(), 2)
            _check(0 < size <= len(frame) - offset, "the plain decoder asked for more than the frame")
            chunk = frame[offset:offset + size]
            offset += size
            try:
                decoded = decoder.try_decode(chunk)
            except Sv2CodecError.MissingBytes:
                pass
        _check(offset == len(frame), "the plain decoder left bytes of the frame fed in pieces")
        _check(
            decoded.is_SETUP_CONNECTION_SUCCESS() and decoded.message.used_version == 2,
            "a message fed in pieces did not round trip plain",
        )
        _check(decoder.buffer_size() == 6, "the plain decoder does not ask for the next header after pieces")

        # frames that are not a message: the decoder goes on with the next frame
        _expect(
            Sv2CodecError.FailedToDecodeFrame,
            lambda: decoder.try_decode(bytes.fromhex("0000ff000000")),
            "frame of a message type no subprotocol has",
        )
        e = _expect(
            Sv2CodecError.UnknownExtension,
            lambda: decoder.try_decode(bytes.fromhex("77f701000000")),
            "frame of an extension the crates do not know",
        )
        _check(e.extension_type == 0x7777, "the refusal of an unknown extension does not carry its type")
        # a frame that declares no payload is whole with its header: the call that receives the
        # header reports it, and the decoder asks for a header again
        _check(decoder.buffer_size() == 6, "the plain decoder does not ask for a header after a refused frame")
        e = _expect(
            Sv2CodecError.UnknownExtension,
            lambda: decoder.try_decode(bytes.fromhex("777701000000")),
            "frame with no payload of an extension the crates do not know",
        )
        _check(e.extension_type == 0x7777, "the refusal of a frame with no payload does not carry its extension type")
        _check(decoder.buffer_size() == 6, "the plain decoder does not ask for a header after a frame with no payload")
        wrong_bit = bytes.fromhex("0080") + frame[2:]
        _expect(Sv2CodecError.MissingBytes, lambda: decoder.try_decode(wrong_bit[:6]), "header with the wrong channel_msg bit")
        _expect(
            Sv2CodecError.FailedToDecodeFrame,
            lambda: decoder.try_decode(wrong_bit[6:]),
            "frame with a channel_msg bit its message type does not have",
        )
        decoded, rounds = _decode(decoder, frame)
        _check(
            decoded.is_SETUP_CONNECTION_SUCCESS() and rounds == 2,
            "the plain decoder did not go on after the frames it refused",
        )

        # a frame longer than a chunk is read a chunk at a time
        transaction = b"\xab" * 200_000
        long_frame = encoder.encode(
            Sv2Message.REQUEST_TRANSACTION_DATA_SUCCESS(
                RequestTransactionDataSuccess(template_id=1, excess_data=b"", transaction_list=[transaction])
            )
        )
        decoded, rounds = _decode(decoder, long_frame)
        _check(rounds == 5, "a plain frame of 200000 bytes was not read in a header and four chunks")
        _check(decoded.message.transaction_list == [transaction], "a plain frame longer than a chunk did not round trip")

        # messages the crates refuse to encode: the encoder goes on with the next message
        e = _expect(
            Sv2CodecError.Sv2MessagesError,
            lambda: encoder.encode(Sv2Message.SETUP_CONNECTION(_setup_connection(vendor="Min\ner"))),
            "string with a control character",
        )
        _check(isinstance(e.error, Sv2MessageError.FailedToSerializeString), "string with a control character: another reason")
        _expect(
            Sv2CodecError.FailedToConvertMessageToFrame,
            lambda: encoder.encode(
                Sv2Message.UPDATE_CHANNEL(UpdateChannel(channel_id=1, nominal_hash_rate=math.nan, max_target=b"\xff" * 32))
            ),
            "nominal hash rate that is not a number",
        )
        _check(encoder.encode(success) == SUCCESS_FRAME, "the plain encoder did not go on after the messages it refused")

        # a plain encoder and decoder of a given capacity work as the default ones do
        for capacity in (0, 16, 1 << 20):
            sized_encoder = Sv2PlainEncoder.with_capacity(capacity)
            sized_decoder = Sv2PlainDecoder.with_capacity(capacity)
            _check(
                sized_encoder.encode(success) == SUCCESS_FRAME,
                "a plain encoder of a given capacity does not encode as the default one",
            )
            decoded, rounds = _decode(sized_decoder, frame)
            _check(
                decoded.is_SETUP_CONNECTION_SUCCESS() and decoded.message.used_version == 2 and rounds == 2,
                "a plain decoder of a given capacity does not decode as the default one",
            )
        _expect(
            Sv2CodecError.InvalidCapacity,
            lambda: Sv2PlainEncoder.with_capacity(2**64 - 1),
            "plain encoder of a capacity no allocation can have",
        )
        _expect(
            Sv2CodecError.InvalidCapacity,
            lambda: Sv2PlainDecoder.with_capacity(2**64 - 1),
            "plain decoder of a capacity no allocation can have",
        )

        # --- the flags of SetupConnection ---

        _check(sv2_has_requires_std_job(1), "REQUIRES_STANDARD_JOBS is not bit 0")
        _check(not sv2_has_requires_std_job(6), "REQUIRES_STANDARD_JOBS is read from another bit")
        _check(sv2_has_work_selection(2), "REQUIRES_WORK_SELECTION is not bit 1")
        _check(not sv2_has_work_selection(5), "REQUIRES_WORK_SELECTION is read from another bit")
        _check(sv2_has_version_rolling(4), "REQUIRES_VERSION_ROLLING is not bit 2")
        _check(not sv2_has_version_rolling(3), "REQUIRES_VERSION_ROLLING is read from another bit")
        _check(sv2_has_declare_tx_data(1), "DECLARE_TX_DATA is not bit 0")
        _check(not sv2_has_declare_tx_data(6), "DECLARE_TX_DATA is read from another bit")

        _check(sv2_setup_connection_check_flags(0, 2, 2), "mining: work selection on both sides")
        _check(not sv2_setup_connection_check_flags(0, 2, 0), "mining: work selection on the available side only")
        _check(sv2_setup_connection_check_flags(0, 4, 4), "mining: version rolling on both sides")
        _check(not sv2_setup_connection_check_flags(0, 4, 0), "mining: version rolling on the available side only")
        _check(sv2_setup_connection_check_flags(0, 1, 0), "mining: standard jobs on the available side only")
        _check(sv2_setup_connection_check_flags(0, 0, 6), "mining: flags on the required side only")
        _check(sv2_setup_connection_check_flags(1, 1, 1), "job declaration: bit 0 on both sides")
        _check(not sv2_setup_connection_check_flags(1, 1, 0), "job declaration: bit 0 on the available side only")
        _check(sv2_setup_connection_check_flags(1, 0, 1), "job declaration: bit 0 on the required side only")
        _check(not sv2_setup_connection_check_flags(2, 0, 0), "template distribution has no flags")
        _check(not sv2_setup_connection_check_flags(0x7f, 0, 0), "a protocol the crate has no name for has no flags")

        # --- the helpers of SetupConnection ---

        _check(sv2_setup_connection_get_version(_setup_connection(2, 2), 2, 2) == 2, "version of two equal ranges")
        _check(sv2_setup_connection_get_version(_setup_connection(2, 4), 3, 3) == 3, "version of a range inside the message's")
        _check(sv2_setup_connection_get_version(_setup_connection(2, 4), 1, 6) == 4, "version of a range around the message's")
        _check(sv2_setup_connection_get_version(_setup_connection(2, 4), 5, 6) is None, "version of a range above the message's")
        _check(sv2_setup_connection_get_version(_setup_connection(2, 4), 1, 1) is None, "version of a range below the message's")
        _expect(
            Sv2MessageError.FailedToSerializeString,
            lambda: sv2_setup_connection_get_version(_setup_connection(vendor="Min\ner"), 2, 2),
            "version of a message with a string no message can carry",
        )

        _check(not sv2_setup_connection_requires_standard_job(_setup_connection(flags=6)), "standard jobs without the flag")
        _check(sv2_setup_connection_requires_standard_job(_setup_connection(flags=1)), "standard jobs with the flag")
        _expect(
            Sv2MessageError.FailedToSerializeString,
            lambda: sv2_setup_connection_requires_standard_job(_setup_connection(vendor="Min\ner")),
            "standard jobs of a message with a string no message can carry",
        )

        flagged = sv2_setup_connection_set_requires_standard_job(_setup_connection(flags=4))
        _check(flagged.flags == 5, "set_requires_standard_job does not add bit 0 to the flags")
        _check(
            flagged.endpoint_host == "test.example.com" and flagged.max_version == 2,
            "set_requires_standard_job changed another field",
        )
        _expect(
            Sv2MessageError.FailedToSerializeString,
            lambda: sv2_setup_connection_set_requires_standard_job(_setup_connection(vendor="Min\ner")),
            "set_requires_standard_job on a message with a string no message can carry",
        )
        flagged = sv2_setup_connection_allow_full_template_mode(_setup_connection(flags=4))
        _check(flagged.flags == 5, "allow_full_template_mode does not add bit 0 to the flags")
        _check(
            flagged.endpoint_host == "test.example.com" and flagged.max_version == 2,
            "allow_full_template_mode changed another field",
        )
        _expect(
            Sv2MessageError.FailedToSerializeString,
            lambda: sv2_setup_connection_allow_full_template_mode(_setup_connection(vendor="Min\ner")),
            "allow_full_template_mode on a message with a string no message can carry",
        )

        # --- the constructors of OpenMiningChannelError ---

        error = sv2_open_mining_channel_error_new_max_target_out_of_range(7)
        _check(
            error.request_id == 7 and error.error_code == "max-target-out-of-range",
            "OpenMiningChannelError for a max target out of range",
        )
        error = sv2_open_mining_channel_error_unsupported_extranonce_size(8)
        _check(
            error.request_id == 8 and error.error_code == "unsupported-min-extranonce-size",
            "OpenMiningChannelError for an unsupported extranonce size",
        )
        error = sv2_open_mining_channel_error_new_unknown_user(9)
        _check(
            error.request_id == 9 and error.error_code == "unknown-user",
            "OpenMiningChannelError for an unknown user",
        )

        # --- the constants, against the values the crate sources have ---

        ch = sv2_channels_constants()
        common = sv2_common_messages_constants()
        mining = sv2_mining_constants()
        tdp = sv2_template_distribution_constants()
        jdp = sv2_job_declaration_constants()
        _check(ch.version_rolling_mask == 0x1fffffe0, "channels_sv2::VERSION_ROLLING_MASK")
        _check(ch.max_future_block_time == 7200, "channels_sv2::MAX_FUTURE_BLOCK_TIME")
        _check(ch.max_script_sig_size == 100, "channels_sv2::MAX_SCRIPT_SIG_SIZE")
        _check(ch.worst_case_tip_minutes == 600, "channels_sv2::WORST_CASE_TIP_MINUTES")
        _check(ch.past_prev_hashes == 3, "channels_sv2::PAST_PREV_HASHES")
        _check(ch.seen_shares_margin == 2, "channels_sv2::SEEN_SHARES_MARGIN")
        _check(ch.min_seen_shares_cap == 4096, "channels_sv2::MIN_SEEN_SHARES_CAP")
        _check(ch.max_seen_shares_cap == 1048576, "channels_sv2::MAX_SEEN_SHARES_CAP")
        _check(ch.max_extranonce_len == 32, "channels_sv2::MAX_EXTRANONCE_LEN")
        _check(ch.max_future_jobs == 16, "channels_sv2::client::MAX_FUTURE_JOBS")
        _check(ch.max_past_jobs == 16, "channels_sv2::client::MAX_PAST_JOBS")
        _check(ch.max_seen_shares == 4096, "channels_sv2::client::MAX_SEEN_SHARES")
        _check(ch.unknown_error_code == "unknown", "channels_sv2::client::share_accounting::UNKNOWN_ERROR_CODE")
        _check(ch.max_coinbase_prefix_size == 8, "channels_sv2::server::jobs::factory::MAX_COINBASE_PREFIX_SIZE")
        _check(common.sv2_mining_protocol_discriminant == 0, "common_messages_sv2::SV2_MINING_PROTOCOL_DISCRIMINANT")
        _check(common.sv2_job_declaration_protocol_discriminant == 1, "common_messages_sv2::SV2_JOB_DECLARATION_PROTOCOL_DISCRIMINANT")
        _check(common.sv2_template_distribution_protocol_discriminant == 2, "common_messages_sv2::SV2_TEMPLATE_DISTRIBUTION_PROTOCOL_DISCRIMINANT")
        _check(common.message_type_setup_connection == 0x00, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION")
        _check(common.message_type_setup_connection_success == 0x01, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS")
        _check(common.message_type_setup_connection_error == 0x02, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_ERROR")
        _check(common.message_type_channel_endpoint_changed == 0x03, "common_messages_sv2::MESSAGE_TYPE_CHANNEL_ENDPOINT_CHANGED")
        _check(common.message_type_reconnect == 0x04, "common_messages_sv2::MESSAGE_TYPE_RECONNECT")
        _check(common.error_code_setup_connection_unsupported_feature_flags == "unsupported-feature-flags", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_FEATURE_FLAGS")
        _check(common.error_code_setup_connection_unsupported_protocol == "unsupported-protocol", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_PROTOCOL")
        _check(common.error_code_setup_connection_missing_declare_tx_data_flag == "missing-declare-tx-data-flag", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_MISSING_DECLARE_TX_DATA_FLAG")
        _check(common.error_code_setup_connection_protocol_version_mismatch == "protocol-version-mismatch", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_PROTOCOL_VERSION_MISMATCH")
        _check(mining.message_type_open_standard_mining_channel == 0x10, "mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL")
        _check(mining.message_type_open_standard_mining_channel_success == 0x11, "mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS")
        _check(mining.message_type_open_mining_channel_error == 0x12, "mining_sv2::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR")
        _check(mining.message_type_open_extended_mining_channel == 0x13, "mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL")
        _check(mining.message_type_open_extended_mining_channel_success == 0x14, "mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS")
        _check(mining.message_type_new_mining_job == 0x15, "mining_sv2::MESSAGE_TYPE_NEW_MINING_JOB")
        _check(mining.message_type_update_channel == 0x16, "mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL")
        _check(mining.message_type_update_channel_error == 0x17, "mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL_ERROR")
        _check(mining.message_type_close_channel == 0x18, "mining_sv2::MESSAGE_TYPE_CLOSE_CHANNEL")
        _check(mining.message_type_set_extranonce_prefix == 0x19, "mining_sv2::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX")
        _check(mining.message_type_submit_shares_standard == 0x1a, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD")
        _check(mining.message_type_submit_shares_extended == 0x1b, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED")
        _check(mining.message_type_submit_shares_success == 0x1c, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS")
        _check(mining.message_type_submit_shares_error == 0x1d, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_ERROR")
        _check(mining.message_type_new_extended_mining_job == 0x1f, "mining_sv2::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB")
        _check(mining.message_type_mining_set_new_prev_hash == 0x20, "mining_sv2::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH")
        _check(mining.message_type_set_target == 0x21, "mining_sv2::MESSAGE_TYPE_SET_TARGET")
        _check(mining.message_type_set_custom_mining_job == 0x22, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB")
        _check(mining.message_type_set_custom_mining_job_success == 0x23, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_SUCCESS")
        _check(mining.message_type_set_custom_mining_job_error == 0x24, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_ERROR")
        _check(mining.message_type_set_group_channel == 0x25, "mining_sv2::MESSAGE_TYPE_SET_GROUP_CHANNEL")
        _check(mining.error_code_open_mining_channel_standard_channels_not_supported_for_custom_work == "standard-channels-not-supported-for-custom-work", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_STANDARD_CHANNELS_NOT_SUPPORTED_FOR_CUSTOM_WORK")
        _check(mining.error_code_open_mining_channel_extended_channels_not_supported_for_standard_jobs == "extended-channels-not-supported-for-standard-jobs", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_EXTENDED_CHANNELS_NOT_SUPPORTED_FOR_STANDARD_JOBS")
        _check(mining.error_code_open_mining_channel_channel_capacity_exhausted == "channel-capacity-exhausted", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_CHANNEL_CAPACITY_EXHAUSTED")
        _check(mining.error_code_open_mining_channel_invalid_user_identity == "invalid-user-identity", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_USER_IDENTITY")
        _check(mining.error_code_open_mining_channel_invalid_nominal_hashrate == "invalid-nominal-hashrate", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_NOMINAL_HASHRATE")
        _check(mining.error_code_open_mining_channel_min_extranonce_size_too_large == "min-extranonce-size-too-large", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE")
        _check(mining.error_code_open_mining_channel_max_target_out_of_range == "max-target-out-of-range", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MAX_TARGET_OUT_OF_RANGE")
        _check(mining.error_code_open_mining_channel_unsupported_min_extranonce_size == "unsupported-min-extranonce-size", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNSUPPORTED_MIN_EXTRANONCE_SIZE")
        _check(mining.error_code_open_mining_channel_unknown_user == "unknown-user", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNKNOWN_USER")
        _check(mining.error_code_update_channel_invalid_nominal_hashrate == "invalid-nominal-hashrate", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_NOMINAL_HASHRATE")
        _check(mining.error_code_update_channel_max_target_out_of_range == "max-target-out-of-range", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_MAX_TARGET_OUT_OF_RANGE")
        _check(mining.error_code_update_channel_invalid_channel_id == "invalid-channel-id", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_CHANNEL_ID")
        _check(mining.error_code_submit_shares_invalid_channel_id == "invalid-channel-id", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID")
        _check(mining.error_code_submit_shares_invalid_share == "invalid-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_SHARE")
        _check(mining.error_code_submit_shares_stale_share == "stale-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_STALE_SHARE")
        _check(mining.error_code_submit_shares_invalid_job_id == "invalid-job-id", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_JOB_ID")
        _check(mining.error_code_submit_shares_difficulty_too_low == "difficulty-too-low", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_DIFFICULTY_TOO_LOW")
        _check(mining.error_code_submit_shares_duplicate_share == "duplicate-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE")
        _check(mining.error_code_submit_shares_bad_extranonce_size == "bad-extranonce-size", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_BAD_EXTRANONCE_SIZE")
        _check(mining.error_code_version_rolling_not_allowed == "version-rolling-not-allowed", "mining_sv2::ERROR_CODE_VERSION_ROLLING_NOT_ALLOWED")
        _check(mining.error_code_submit_shares_invalid_non_rollable_version_bit == "invalid-non-rollable-version-bit", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT")
        _check(mining.error_code_set_custom_mining_job_jd_not_supported == "jd-not-supported", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JD_NOT_SUPPORTED")
        _check(mining.error_code_set_custom_mining_job_invalid_channel_id == "invalid-channel-id", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_CHANNEL_ID")
        _check(mining.error_code_set_custom_mining_job_invalid_mining_job_token == "invalid-mining-job-token", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MINING_JOB_TOKEN")
        _check(mining.error_code_set_custom_mining_job_job_not_yet_validated == "job-not-yet-validated", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JOB_NOT_YET_VALIDATED")
        _check(mining.error_code_set_custom_mining_job_stale_chain_tip == "stale-chain-tip", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_STALE_CHAIN_TIP")
        _check(mining.error_code_set_custom_mining_job_invalid_ntime_start == "invalid-ntime-start", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NTIME_START")
        _check(mining.error_code_set_custom_mining_job_invalid_nbits == "invalid-nbits", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NBITS")
        _check(mining.error_code_set_custom_mining_job_invalid_version == "invalid-version", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_VERSION")
        _check(mining.error_code_set_custom_mining_job_invalid_coinbase_tx == "invalid-coinbase-tx", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX")
        _check(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_version == "invalid-coinbase-tx-version", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_VERSION")
        _check(mining.error_code_set_custom_mining_job_invalid_coinbase_prefix == "invalid-coinbase-prefix", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_PREFIX")
        _check(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_input_n_sequence == "invalid-coinbase-tx-input-n-sequence", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_INPUT_N_SEQUENCE")
        _check(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_outputs == "invalid-coinbase-tx-outputs", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_OUTPUTS")
        _check(mining.error_code_set_custom_mining_job_invalid_coinbase_tx_locktime == "invalid-coinbase-tx-locktime", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_LOCKTIME")
        _check(mining.error_code_set_custom_mining_job_invalid_merkle_path == "invalid-merkle-path", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MERKLE_PATH")
        _check(tdp.message_type_coinbase_output_constraints == 0x70, "template_distribution_sv2::MESSAGE_TYPE_COINBASE_OUTPUT_CONSTRAINTS")
        _check(tdp.message_type_new_template == 0x71, "template_distribution_sv2::MESSAGE_TYPE_NEW_TEMPLATE")
        _check(tdp.message_type_set_new_prev_hash == 0x72, "template_distribution_sv2::MESSAGE_TYPE_SET_NEW_PREV_HASH")
        _check(tdp.message_type_request_transaction_data == 0x73, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA")
        _check(tdp.message_type_request_transaction_data_success == 0x74, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_SUCCESS")
        _check(tdp.message_type_request_transaction_data_error == 0x75, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_ERROR")
        _check(tdp.message_type_submit_solution == 0x76, "template_distribution_sv2::MESSAGE_TYPE_SUBMIT_SOLUTION")
        _check(tdp.error_code_request_transaction_data_stale_template_id == "stale-template-id", "template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_STALE_TEMPLATE_ID")
        _check(tdp.error_code_request_transaction_data_template_id_not_found == "template-id-not-found", "template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_TEMPLATE_ID_NOT_FOUND")
        _check(jdp.message_type_allocate_mining_job_token == 0x50, "job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN")
        _check(jdp.message_type_allocate_mining_job_token_success == 0x51, "job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN_SUCCESS")
        _check(jdp.message_type_provide_missing_transactions == 0x55, "job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS")
        _check(jdp.message_type_provide_missing_transactions_success == 0x56, "job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS_SUCCESS")
        _check(jdp.message_type_declare_mining_job == 0x57, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB")
        _check(jdp.message_type_declare_mining_job_success == 0x58, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_SUCCESS")
        _check(jdp.message_type_declare_mining_job_error == 0x59, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_ERROR")
        _check(jdp.message_type_push_solution == 0x60, "job_declaration_sv2::MESSAGE_TYPE_PUSH_SOLUTION")
        _check(jdp.error_code_declare_mining_job_invalid_mining_job_token == "invalid-mining-job-token", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN")
        _check(jdp.error_code_declare_mining_job_missing_txs == "missing-txs", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_MISSING_TXS")
        _check(jdp.error_code_declare_mining_job_invalid_coinbase_tx == "invalid-coinbase-tx", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX")
        _check(jdp.error_code_declare_mining_job_invalid_coinbase_tx_input == "invalid-coinbase-tx-input", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX_INPUT")
        _check(jdp.error_code_declare_mining_job_internal_error == "internal-error", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INTERNAL_ERROR")
        _check(jdp.error_code_declare_mining_job_stale_chain_tip == "stale-chain-tip", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_STALE_CHAIN_TIP")
        _check(jdp.error_code_declare_mining_job_invalid_job == "invalid-job", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB")
        ext = sv2_extensions_constants()
        _check(ext.extension_type_extensions_negotiation == 0x0001, "extensions_sv2::EXTENSION_TYPE_EXTENSIONS_NEGOTIATION")
        _check(ext.extension_type_worker_hashrate_tracking == 0x0002, "extensions_sv2::EXTENSION_TYPE_WORKER_HASHRATE_TRACKING")
        _check(ext.message_type_request_extensions == 0x00, "extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS")
        _check(ext.message_type_request_extensions_success == 0x01, "extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS_SUCCESS")
        _check(ext.message_type_request_extensions_error == 0x02, "extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS_ERROR")
        _check(ext.tlv_field_type_user_identity == 0x01, "extensions_sv2::TLV_FIELD_TYPE_USER_IDENTITY")
        _check(ext.max_user_identity_length == 32, "extensions_sv2::MAX_USER_IDENTITY_LENGTH")

        # --- the user identity of Worker-Specific Hashrate Tracking ---

        identity = Sv2UserIdentity("Worker_001")
        _check(identity.as_str() == "Worker_001", "the string of a user identity")
        _check(identity.as_bytes() == b"Worker_001", "the bytes of a user identity")
        _check(identity.len() == 10, "the length of a user identity")
        _check(not identity.is_empty(), "a user identity of 10 bytes is empty")
        identity = Sv2UserIdentity.from_bytes(b"Worker_123")
        _check(identity.as_str() == "Worker_123", "the string of a user identity from bytes")
        _check(identity.as_bytes() == b"Worker_123", "the bytes of a user identity from bytes")
        _check(identity.len() == 10, "the length of a user identity from bytes")
        _check(not identity.is_empty(), "a user identity from 10 bytes is empty")
        identity = Sv2UserIdentity("")
        _check(identity.is_empty(), "a user identity of no bytes is not empty")
        _check(identity.len() == 0, "the length of an empty user identity")
        _check(Sv2UserIdentity.from_bytes(b"").is_empty(), "a user identity from no bytes is not empty")
        _check(Sv2UserIdentity("x" * 32).len() == 32, "a user identity of 32 characters")
        _check(Sv2UserIdentity.from_bytes(b"x" * 32).len() == 32, "a user identity of 32 bytes")
        e = _expect(
            Sv2UserIdentityError.InvalidUserIdentity, lambda: Sv2UserIdentity("x" * 33), "a user identity of 33 characters"
        )
        _check(e.reason == "UserIdentity exceeds 32 bytes", "the reason of a user identity of 33 characters")
        e = _expect(
            Sv2UserIdentityError.InvalidUserIdentity,
            lambda: Sv2UserIdentity.from_bytes(b"x" * 33),
            "a user identity of 33 bytes",
        )
        _check(e.reason == "UserIdentity exceeds 32 bytes", "the reason of a user identity of 33 bytes")
        e = _expect(
            Sv2UserIdentityError.InvalidUserIdentity, lambda: Sv2UserIdentity("w\u00f6rker"), "a user identity that is not ASCII"
        )
        _check(
            e.reason == "UserIdentity holds a byte that is not printable ASCII",
            "the reason of a user identity that is not ASCII",
        )
        _check(Sv2UserIdentity.from_bytes(b"w ~").as_str() == "w ~", "a user identity of the first and last printable bytes")
        for byte in (0x1F, 0x7F):
            e = _expect(
                Sv2UserIdentityError.InvalidUserIdentity,
                lambda: Sv2UserIdentity.from_bytes(bytes([0x77, byte])),
                "a user identity with a byte that is not printable",
            )
            _check(
                e.reason == "UserIdentity holds a byte that is not printable ASCII",
                "the reason of a user identity with a byte that is not printable",
            )

        print("✓ Message utilities test passed")
        return True
    except Exception as e:
        print(f"✗ Message utilities test failed: {e}")
        traceback.print_exc()
        return False


if __name__ == "__main__":
    success = test_message_utilities()
    exit(0 if success else 1)
