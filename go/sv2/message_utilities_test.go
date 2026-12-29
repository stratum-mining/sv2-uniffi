package sv2_test

import (
	"bytes"
	"errors"
	"math"
	"strings"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// SetupConnectionSuccess(used_version=2, flags=0): a header of extension type 0, message type
// 0x01 and a length of 6, then the payload.
var successFrame = []byte{0x00, 0x00, 0x01, 0x06, 0x00, 0x00, 0x02, 0x00, 0x00, 0x00, 0x00, 0x00}

func utilitySetupConnection(minVersion uint16, maxVersion uint16, flags uint32, vendor string) sv2.SetupConnection {
	message := makeSetupConnection("test.example.com", 4444)
	message.Protocol = 0
	message.MinVersion = minVersion
	message.MaxVersion = maxVersion
	message.Flags = flags
	message.Vendor = vendor
	return message
}

// The encoder and decoder of frames that are not encrypted, the helpers the message crates have
// next to their messages, and the constants of the crates.
func TestMessageUtilities(t *testing.T) {
	check := func(condition bool, what string) {
		t.Helper()
		if !condition {
			t.Fatal(what)
		}
	}
	expect := func(target error, err error, what string) {
		t.Helper()
		if !errors.Is(err, target) {
			t.Fatalf("%s: expected %v, got %v", what, target, err)
		}
	}
	setupConnection := func(minVersion uint16, maxVersion uint16, flags uint32) sv2.SetupConnection {
		return utilitySetupConnection(minVersion, maxVersion, flags, "Test Miner")
	}
	unprintable := func() sv2.SetupConnection {
		return utilitySetupConnection(2, 2, 0, "Min\ner")
	}

	// --- the plain encoder and decoder ---

	success := makeSetupConnectionSuccessMessage(2, 0)
	encoder := sv2.NewSv2PlainEncoder()
	defer encoder.Destroy()
	decoder := sv2.NewSv2PlainDecoder()
	defer decoder.Destroy()
	// Feeds `frame` to the decoder as it asks for it: the message and the rounds it took.
	decode := func(frame []byte) (sv2.Sv2Message, int) {
		t.Helper()
		offset := 0
		rounds := 0
		for {
			size := int(val(decoder.BufferSize()))
			check(size <= 65535, "the plain decoder asked for more than 65535 bytes")
			check(offset+size <= len(frame), "the plain decoder asked for more than the frame")
			rounds++
			chunk := frame[offset : offset+size]
			offset += size
			message, err := decoder.TryDecode(chunk)
			if errors.Is(err, sv2.ErrSv2CodecErrorMissingBytes) {
				continue
			}
			if err != nil {
				t.Fatal(err)
			}
			check(offset == len(frame), "the plain decoder left bytes of the frame")
			return message, rounds
		}
	}
	frame := val(encoder.Encode(success))
	check(bytes.Equal(frame, successFrame), "a plain frame is not its header and its payload")

	check(val(decoder.BufferSize()) == 6, "a new plain decoder does not ask for a header")
	_, err := decoder.TryDecode(frame[:7])
	var invalidSize *sv2.Sv2CodecErrorInvalidDataSize
	check(errors.As(err, &invalidSize), "data longer than asked for: expected Sv2CodecErrorInvalidDataSize")
	check(invalidSize.Expected == 6 && invalidSize.Actual == 7, "the refusal of data longer than asked for does not carry the sizes")
	check(val(decoder.BufferSize()) == 6, "the plain decoder took data longer than asked for")
	_, err = decoder.TryDecode([]byte{})
	expect(sv2.ErrSv2CodecErrorMissingBytes, err, "no data")
	_, err = decoder.TryDecode(frame[:6])
	expect(sv2.ErrSv2CodecErrorMissingBytes, err, "header of a frame with a payload")
	check(val(decoder.BufferSize()) == 6, "the plain decoder does not ask for the payload")
	decoded := val(decoder.TryDecode(frame[6:]))
	decodedSuccess, isSuccess := decoded.(sv2.Sv2MessageSetupConnectionSuccess)
	check(isSuccess && decodedSuccess.Message.UsedVersion == 2, "a message did not round trip plain")
	check(val(decoder.BufferSize()) == 6, "the plain decoder does not ask for the next header")

	// a frame fed a few bytes at a time, as reads that return fewer bytes than asked for
	_, err = decoder.TryDecode(frame[:1])
	expect(sv2.ErrSv2CodecErrorMissingBytes, err, "first byte of a header")
	check(val(decoder.BufferSize()) == 5, "the plain decoder does not ask for the rest of the header after 1 byte")
	_, err = decoder.TryDecode(frame[1:4])
	expect(sv2.ErrSv2CodecErrorMissingBytes, err, "three more bytes of a header")
	check(val(decoder.BufferSize()) == 2, "the plain decoder does not ask for the rest of the header after 4 bytes")
	offset := 4
	for decoded = nil; decoded == nil; {
		size := min(int(val(decoder.BufferSize())), 2)
		check(0 < size && size <= len(frame)-offset, "the plain decoder asked for more than the frame")
		chunk := frame[offset : offset+size]
		offset += size
		decoded, err = decoder.TryDecode(chunk)
		if err != nil && !errors.Is(err, sv2.ErrSv2CodecErrorMissingBytes) {
			t.Fatal(err)
		}
	}
	check(offset == len(frame), "the plain decoder left bytes of the frame fed in pieces")
	decodedSuccess, isSuccess = decoded.(sv2.Sv2MessageSetupConnectionSuccess)
	check(isSuccess && decodedSuccess.Message.UsedVersion == 2, "a message fed in pieces did not round trip plain")
	check(val(decoder.BufferSize()) == 6, "the plain decoder does not ask for the next header after pieces")

	// frames that are not a message: the decoder goes on with the next frame
	_, err = decoder.TryDecode([]byte{0x00, 0x00, 0xff, 0x00, 0x00, 0x00})
	expect(sv2.ErrSv2CodecErrorFailedToDecodeFrame, err, "frame of a message type no subprotocol has")
	_, err = decoder.TryDecode([]byte{0x77, 0xf7, 0x01, 0x00, 0x00, 0x00})
	var unknownExtension *sv2.Sv2CodecErrorUnknownExtension
	check(errors.As(err, &unknownExtension), "frame of an extension the crates do not know: expected Sv2CodecErrorUnknownExtension")
	check(unknownExtension.ExtensionType == 0x7777, "the refusal of an unknown extension does not carry its type")
	// a frame that declares no payload is whole with its header: the call that receives the
	// header reports it, and the decoder asks for a header again
	check(val(decoder.BufferSize()) == 6, "the plain decoder does not ask for a header after a refused frame")
	_, err = decoder.TryDecode([]byte{0x77, 0x77, 0x01, 0x00, 0x00, 0x00})
	var noPayload *sv2.Sv2CodecErrorUnknownExtension
	check(errors.As(err, &noPayload), "frame with no payload of an extension the crates do not know: expected Sv2CodecErrorUnknownExtension")
	check(noPayload.ExtensionType == 0x7777, "the refusal of a frame with no payload does not carry its extension type")
	check(val(decoder.BufferSize()) == 6, "the plain decoder does not ask for a header after a frame with no payload")
	wrongBit := append([]byte{0x00, 0x80}, frame[2:]...)
	_, err = decoder.TryDecode(wrongBit[:6])
	expect(sv2.ErrSv2CodecErrorMissingBytes, err, "header with the wrong channel_msg bit")
	_, err = decoder.TryDecode(wrongBit[6:])
	expect(sv2.ErrSv2CodecErrorFailedToDecodeFrame, err, "frame with a channel_msg bit its message type does not have")
	decoded, rounds := decode(frame)
	_, isSuccess = decoded.(sv2.Sv2MessageSetupConnectionSuccess)
	check(isSuccess && rounds == 2, "the plain decoder did not go on after the frames it refused")

	// a frame longer than a chunk is read a chunk at a time
	transaction := repeatedByte(0xab, 200_000)
	longFrame := val(encoder.Encode(sv2.Sv2MessageRequestTransactionDataSuccess{
		Message: sv2.RequestTransactionDataSuccess{
			TemplateId:      1,
			ExcessData:      []byte{},
			TransactionList: [][]byte{transaction},
		},
	}))
	decoded, rounds = decode(longFrame)
	check(rounds == 5, "a plain frame of 200000 bytes was not read in a header and four chunks")
	longMessage, isLong := decoded.(sv2.Sv2MessageRequestTransactionDataSuccess)
	check(
		isLong && len(longMessage.Message.TransactionList) == 1 && bytes.Equal(longMessage.Message.TransactionList[0], transaction),
		"a plain frame longer than a chunk did not round trip",
	)

	// messages the crates refuse to encode: the encoder goes on with the next message
	_, err = encoder.Encode(sv2.Sv2MessageSetupConnection{Message: unprintable()})
	var refused *sv2.Sv2CodecErrorSv2MessagesError
	check(errors.As(err, &refused), "string with a control character: expected Sv2CodecErrorSv2MessagesError")
	check(errors.Is(refused.Error_, sv2.ErrSv2MessageErrorFailedToSerializeString), "string with a control character: another reason")
	_, err = encoder.Encode(sv2.Sv2MessageUpdateChannel{
		Message: sv2.UpdateChannel{ChannelId: 1, NominalHashRate: float32(math.NaN()), MaxTarget: repeatedByte(0xff, 32)},
	})
	expect(sv2.ErrSv2CodecErrorFailedToConvertMessageToFrame, err, "nominal hash rate that is not a number")
	check(bytes.Equal(val(encoder.Encode(success)), successFrame), "the plain encoder did not go on after the messages it refused")

	// a plain encoder and decoder of a given capacity work as the default ones do
	for _, capacity := range []uint64{0, 16, 1 << 20} {
		sizedEncoder := val(sv2.Sv2PlainEncoderWithCapacity(capacity))
		defer sizedEncoder.Destroy()
		sizedDecoder := val(sv2.Sv2PlainDecoderWithCapacity(capacity))
		defer sizedDecoder.Destroy()
		check(
			bytes.Equal(val(sizedEncoder.Encode(success)), successFrame),
			"a plain encoder of a given capacity does not encode as the default one",
		)
		_, err = sizedDecoder.TryDecode(frame[:6])
		rounds = 1
		var sized sv2.Sv2Message
		if errors.Is(err, sv2.ErrSv2CodecErrorMissingBytes) {
			sized, err = sizedDecoder.TryDecode(frame[6:])
			rounds = 2
		}
		sizedSuccess, isSized := sized.(sv2.Sv2MessageSetupConnectionSuccess)
		check(
			err == nil && isSized && sizedSuccess.Message.UsedVersion == 2 && rounds == 2,
			"a plain decoder of a given capacity does not decode as the default one",
		)
	}
	_, err = sv2.Sv2PlainEncoderWithCapacity(math.MaxUint64)
	expect(sv2.ErrSv2CodecErrorInvalidCapacity, err, "plain encoder of a capacity no allocation can have")
	_, err = sv2.Sv2PlainDecoderWithCapacity(math.MaxUint64)
	expect(sv2.ErrSv2CodecErrorInvalidCapacity, err, "plain decoder of a capacity no allocation can have")

	// --- the flags of SetupConnection ---

	check(sv2.Sv2HasRequiresStdJob(1), "REQUIRES_STANDARD_JOBS is not bit 0")
	check(!sv2.Sv2HasRequiresStdJob(6), "REQUIRES_STANDARD_JOBS is read from another bit")
	check(sv2.Sv2HasWorkSelection(2), "REQUIRES_WORK_SELECTION is not bit 1")
	check(!sv2.Sv2HasWorkSelection(5), "REQUIRES_WORK_SELECTION is read from another bit")
	check(sv2.Sv2HasVersionRolling(4), "REQUIRES_VERSION_ROLLING is not bit 2")
	check(!sv2.Sv2HasVersionRolling(3), "REQUIRES_VERSION_ROLLING is read from another bit")
	check(sv2.Sv2HasDeclareTxData(1), "DECLARE_TX_DATA is not bit 0")
	check(!sv2.Sv2HasDeclareTxData(6), "DECLARE_TX_DATA is read from another bit")

	check(sv2.Sv2SetupConnectionCheckFlags(0, 2, 2), "mining: work selection on both sides")
	check(!sv2.Sv2SetupConnectionCheckFlags(0, 2, 0), "mining: work selection on the available side only")
	check(sv2.Sv2SetupConnectionCheckFlags(0, 4, 4), "mining: version rolling on both sides")
	check(!sv2.Sv2SetupConnectionCheckFlags(0, 4, 0), "mining: version rolling on the available side only")
	check(sv2.Sv2SetupConnectionCheckFlags(0, 1, 0), "mining: standard jobs on the available side only")
	check(sv2.Sv2SetupConnectionCheckFlags(0, 0, 6), "mining: flags on the required side only")
	check(sv2.Sv2SetupConnectionCheckFlags(1, 1, 1), "job declaration: bit 0 on both sides")
	check(!sv2.Sv2SetupConnectionCheckFlags(1, 1, 0), "job declaration: bit 0 on the available side only")
	check(sv2.Sv2SetupConnectionCheckFlags(1, 0, 1), "job declaration: bit 0 on the required side only")
	check(!sv2.Sv2SetupConnectionCheckFlags(2, 0, 0), "template distribution has no flags")
	check(!sv2.Sv2SetupConnectionCheckFlags(0x7f, 0, 0), "a protocol the crate has no name for has no flags")

	// --- the helpers of SetupConnection ---

	version := val(sv2.Sv2SetupConnectionGetVersion(setupConnection(2, 2, 0), 2, 2))
	check(version != nil && *version == 2, "version of two equal ranges")
	version = val(sv2.Sv2SetupConnectionGetVersion(setupConnection(2, 4, 0), 3, 3))
	check(version != nil && *version == 3, "version of a range inside the message's")
	version = val(sv2.Sv2SetupConnectionGetVersion(setupConnection(2, 4, 0), 1, 6))
	check(version != nil && *version == 4, "version of a range around the message's")
	check(val(sv2.Sv2SetupConnectionGetVersion(setupConnection(2, 4, 0), 5, 6)) == nil, "version of a range above the message's")
	check(val(sv2.Sv2SetupConnectionGetVersion(setupConnection(2, 4, 0), 1, 1)) == nil, "version of a range below the message's")
	_, err = sv2.Sv2SetupConnectionGetVersion(unprintable(), 2, 2)
	expect(sv2.ErrSv2MessageErrorFailedToSerializeString, err, "version of a message with a string no message can carry")

	check(!val(sv2.Sv2SetupConnectionRequiresStandardJob(setupConnection(2, 2, 6))), "standard jobs without the flag")
	check(val(sv2.Sv2SetupConnectionRequiresStandardJob(setupConnection(2, 2, 1))), "standard jobs with the flag")
	_, err = sv2.Sv2SetupConnectionRequiresStandardJob(unprintable())
	expect(sv2.ErrSv2MessageErrorFailedToSerializeString, err, "standard jobs of a message with a string no message can carry")

	flagged := val(sv2.Sv2SetupConnectionSetRequiresStandardJob(setupConnection(2, 2, 4)))
	check(flagged.Flags == 5, "set_requires_standard_job does not add bit 0 to the flags")
	check(flagged.EndpointHost == "test.example.com" && flagged.MaxVersion == 2, "set_requires_standard_job changed another field")
	_, err = sv2.Sv2SetupConnectionSetRequiresStandardJob(unprintable())
	expect(sv2.ErrSv2MessageErrorFailedToSerializeString, err, "set_requires_standard_job on a message with a string no message can carry")
	flagged = val(sv2.Sv2SetupConnectionAllowFullTemplateMode(setupConnection(2, 2, 4)))
	check(flagged.Flags == 5, "allow_full_template_mode does not add bit 0 to the flags")
	check(flagged.EndpointHost == "test.example.com" && flagged.MaxVersion == 2, "allow_full_template_mode changed another field")
	_, err = sv2.Sv2SetupConnectionAllowFullTemplateMode(unprintable())
	expect(sv2.ErrSv2MessageErrorFailedToSerializeString, err, "allow_full_template_mode on a message with a string no message can carry")

	// --- the constructors of OpenMiningChannelError ---

	openError := sv2.Sv2OpenMiningChannelErrorNewMaxTargetOutOfRange(7)
	check(openError.RequestId == 7 && openError.ErrorCode == "max-target-out-of-range", "OpenMiningChannelError for a max target out of range")
	openError = sv2.Sv2OpenMiningChannelErrorUnsupportedExtranonceSize(8)
	check(openError.RequestId == 8 && openError.ErrorCode == "unsupported-min-extranonce-size", "OpenMiningChannelError for an unsupported extranonce size")
	openError = sv2.Sv2OpenMiningChannelErrorNewUnknownUser(9)
	check(openError.RequestId == 9 && openError.ErrorCode == "unknown-user", "OpenMiningChannelError for an unknown user")

	// --- the constants, against the values the crate sources have ---

	ch := sv2.Sv2ChannelsConstants()
	common := sv2.Sv2CommonMessagesConstants()
	mining := sv2.Sv2MiningConstants()
	tdp := sv2.Sv2TemplateDistributionConstants()
	jdp := sv2.Sv2JobDeclarationConstants()
	check(ch.VersionRollingMask == 0x1fffffe0, "channels_sv2::VERSION_ROLLING_MASK")
	check(ch.MaxFutureBlockTime == 7200, "channels_sv2::MAX_FUTURE_BLOCK_TIME")
	check(ch.MaxScriptSigSize == 100, "channels_sv2::MAX_SCRIPT_SIG_SIZE")
	check(ch.WorstCaseTipMinutes == 600, "channels_sv2::WORST_CASE_TIP_MINUTES")
	check(ch.PastPrevHashes == 3, "channels_sv2::PAST_PREV_HASHES")
	check(ch.SeenSharesMargin == 2, "channels_sv2::SEEN_SHARES_MARGIN")
	check(ch.MinSeenSharesCap == 4096, "channels_sv2::MIN_SEEN_SHARES_CAP")
	check(ch.MaxSeenSharesCap == 1048576, "channels_sv2::MAX_SEEN_SHARES_CAP")
	check(ch.MaxExtranonceLen == 32, "channels_sv2::MAX_EXTRANONCE_LEN")
	check(ch.MaxFutureJobs == 16, "channels_sv2::client::MAX_FUTURE_JOBS")
	check(ch.MaxPastJobs == 16, "channels_sv2::client::MAX_PAST_JOBS")
	check(ch.MaxSeenShares == 4096, "channels_sv2::client::MAX_SEEN_SHARES")
	check(ch.UnknownErrorCode == "unknown", "channels_sv2::client::share_accounting::UNKNOWN_ERROR_CODE")
	check(ch.MaxCoinbasePrefixSize == 8, "channels_sv2::server::jobs::factory::MAX_COINBASE_PREFIX_SIZE")
	check(common.Sv2MiningProtocolDiscriminant == 0, "common_messages_sv2::SV2_MINING_PROTOCOL_DISCRIMINANT")
	check(common.Sv2JobDeclarationProtocolDiscriminant == 1, "common_messages_sv2::SV2_JOB_DECLARATION_PROTOCOL_DISCRIMINANT")
	check(common.Sv2TemplateDistributionProtocolDiscriminant == 2, "common_messages_sv2::SV2_TEMPLATE_DISTRIBUTION_PROTOCOL_DISCRIMINANT")
	check(common.MessageTypeSetupConnection == 0x00, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION")
	check(common.MessageTypeSetupConnectionSuccess == 0x01, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_SUCCESS")
	check(common.MessageTypeSetupConnectionError == 0x02, "common_messages_sv2::MESSAGE_TYPE_SETUP_CONNECTION_ERROR")
	check(common.MessageTypeChannelEndpointChanged == 0x03, "common_messages_sv2::MESSAGE_TYPE_CHANNEL_ENDPOINT_CHANGED")
	check(common.MessageTypeReconnect == 0x04, "common_messages_sv2::MESSAGE_TYPE_RECONNECT")
	check(common.ErrorCodeSetupConnectionUnsupportedFeatureFlags == "unsupported-feature-flags", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_FEATURE_FLAGS")
	check(common.ErrorCodeSetupConnectionUnsupportedProtocol == "unsupported-protocol", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_UNSUPPORTED_PROTOCOL")
	check(common.ErrorCodeSetupConnectionMissingDeclareTxDataFlag == "missing-declare-tx-data-flag", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_MISSING_DECLARE_TX_DATA_FLAG")
	check(common.ErrorCodeSetupConnectionProtocolVersionMismatch == "protocol-version-mismatch", "common_messages_sv2::ERROR_CODE_SETUP_CONNECTION_PROTOCOL_VERSION_MISMATCH")
	check(mining.MessageTypeOpenStandardMiningChannel == 0x10, "mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL")
	check(mining.MessageTypeOpenStandardMiningChannelSuccess == 0x11, "mining_sv2::MESSAGE_TYPE_OPEN_STANDARD_MINING_CHANNEL_SUCCESS")
	check(mining.MessageTypeOpenMiningChannelError == 0x12, "mining_sv2::MESSAGE_TYPE_OPEN_MINING_CHANNEL_ERROR")
	check(mining.MessageTypeOpenExtendedMiningChannel == 0x13, "mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL")
	check(mining.MessageTypeOpenExtendedMiningChannelSuccess == 0x14, "mining_sv2::MESSAGE_TYPE_OPEN_EXTENDED_MINING_CHANNEL_SUCCESS")
	check(mining.MessageTypeNewMiningJob == 0x15, "mining_sv2::MESSAGE_TYPE_NEW_MINING_JOB")
	check(mining.MessageTypeUpdateChannel == 0x16, "mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL")
	check(mining.MessageTypeUpdateChannelError == 0x17, "mining_sv2::MESSAGE_TYPE_UPDATE_CHANNEL_ERROR")
	check(mining.MessageTypeCloseChannel == 0x18, "mining_sv2::MESSAGE_TYPE_CLOSE_CHANNEL")
	check(mining.MessageTypeSetExtranoncePrefix == 0x19, "mining_sv2::MESSAGE_TYPE_SET_EXTRANONCE_PREFIX")
	check(mining.MessageTypeSubmitSharesStandard == 0x1a, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_STANDARD")
	check(mining.MessageTypeSubmitSharesExtended == 0x1b, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_EXTENDED")
	check(mining.MessageTypeSubmitSharesSuccess == 0x1c, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_SUCCESS")
	check(mining.MessageTypeSubmitSharesError == 0x1d, "mining_sv2::MESSAGE_TYPE_SUBMIT_SHARES_ERROR")
	check(mining.MessageTypeNewExtendedMiningJob == 0x1f, "mining_sv2::MESSAGE_TYPE_NEW_EXTENDED_MINING_JOB")
	check(mining.MessageTypeMiningSetNewPrevHash == 0x20, "mining_sv2::MESSAGE_TYPE_MINING_SET_NEW_PREV_HASH")
	check(mining.MessageTypeSetTarget == 0x21, "mining_sv2::MESSAGE_TYPE_SET_TARGET")
	check(mining.MessageTypeSetCustomMiningJob == 0x22, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB")
	check(mining.MessageTypeSetCustomMiningJobSuccess == 0x23, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_SUCCESS")
	check(mining.MessageTypeSetCustomMiningJobError == 0x24, "mining_sv2::MESSAGE_TYPE_SET_CUSTOM_MINING_JOB_ERROR")
	check(mining.MessageTypeSetGroupChannel == 0x25, "mining_sv2::MESSAGE_TYPE_SET_GROUP_CHANNEL")
	check(mining.ErrorCodeOpenMiningChannelStandardChannelsNotSupportedForCustomWork == "standard-channels-not-supported-for-custom-work", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_STANDARD_CHANNELS_NOT_SUPPORTED_FOR_CUSTOM_WORK")
	check(mining.ErrorCodeOpenMiningChannelExtendedChannelsNotSupportedForStandardJobs == "extended-channels-not-supported-for-standard-jobs", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_EXTENDED_CHANNELS_NOT_SUPPORTED_FOR_STANDARD_JOBS")
	check(mining.ErrorCodeOpenMiningChannelChannelCapacityExhausted == "channel-capacity-exhausted", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_CHANNEL_CAPACITY_EXHAUSTED")
	check(mining.ErrorCodeOpenMiningChannelInvalidUserIdentity == "invalid-user-identity", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_USER_IDENTITY")
	check(mining.ErrorCodeOpenMiningChannelInvalidNominalHashrate == "invalid-nominal-hashrate", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_INVALID_NOMINAL_HASHRATE")
	check(mining.ErrorCodeOpenMiningChannelMinExtranonceSizeTooLarge == "min-extranonce-size-too-large", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MIN_EXTRANONCE_SIZE_TOO_LARGE")
	check(mining.ErrorCodeOpenMiningChannelMaxTargetOutOfRange == "max-target-out-of-range", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_MAX_TARGET_OUT_OF_RANGE")
	check(mining.ErrorCodeOpenMiningChannelUnsupportedMinExtranonceSize == "unsupported-min-extranonce-size", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNSUPPORTED_MIN_EXTRANONCE_SIZE")
	check(mining.ErrorCodeOpenMiningChannelUnknownUser == "unknown-user", "mining_sv2::ERROR_CODE_OPEN_MINING_CHANNEL_UNKNOWN_USER")
	check(mining.ErrorCodeUpdateChannelInvalidNominalHashrate == "invalid-nominal-hashrate", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_NOMINAL_HASHRATE")
	check(mining.ErrorCodeUpdateChannelMaxTargetOutOfRange == "max-target-out-of-range", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_MAX_TARGET_OUT_OF_RANGE")
	check(mining.ErrorCodeUpdateChannelInvalidChannelId == "invalid-channel-id", "mining_sv2::ERROR_CODE_UPDATE_CHANNEL_INVALID_CHANNEL_ID")
	check(mining.ErrorCodeSubmitSharesInvalidChannelId == "invalid-channel-id", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_CHANNEL_ID")
	check(mining.ErrorCodeSubmitSharesInvalidShare == "invalid-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_SHARE")
	check(mining.ErrorCodeSubmitSharesStaleShare == "stale-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_STALE_SHARE")
	check(mining.ErrorCodeSubmitSharesInvalidJobId == "invalid-job-id", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_JOB_ID")
	check(mining.ErrorCodeSubmitSharesDifficultyTooLow == "difficulty-too-low", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_DIFFICULTY_TOO_LOW")
	check(mining.ErrorCodeSubmitSharesDuplicateShare == "duplicate-share", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_DUPLICATE_SHARE")
	check(mining.ErrorCodeSubmitSharesBadExtranonceSize == "bad-extranonce-size", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_BAD_EXTRANONCE_SIZE")
	check(mining.ErrorCodeVersionRollingNotAllowed == "version-rolling-not-allowed", "mining_sv2::ERROR_CODE_VERSION_ROLLING_NOT_ALLOWED")
	check(mining.ErrorCodeSubmitSharesInvalidNonRollableVersionBit == "invalid-non-rollable-version-bit", "mining_sv2::ERROR_CODE_SUBMIT_SHARES_INVALID_NON_ROLLABLE_VERSION_BIT")
	check(mining.ErrorCodeSetCustomMiningJobJdNotSupported == "jd-not-supported", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JD_NOT_SUPPORTED")
	check(mining.ErrorCodeSetCustomMiningJobInvalidChannelId == "invalid-channel-id", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_CHANNEL_ID")
	check(mining.ErrorCodeSetCustomMiningJobInvalidMiningJobToken == "invalid-mining-job-token", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MINING_JOB_TOKEN")
	check(mining.ErrorCodeSetCustomMiningJobJobNotYetValidated == "job-not-yet-validated", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_JOB_NOT_YET_VALIDATED")
	check(mining.ErrorCodeSetCustomMiningJobStaleChainTip == "stale-chain-tip", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_STALE_CHAIN_TIP")
	check(mining.ErrorCodeSetCustomMiningJobInvalidNtimeStart == "invalid-ntime-start", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NTIME_START")
	check(mining.ErrorCodeSetCustomMiningJobInvalidNbits == "invalid-nbits", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_NBITS")
	check(mining.ErrorCodeSetCustomMiningJobInvalidVersion == "invalid-version", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_VERSION")
	check(mining.ErrorCodeSetCustomMiningJobInvalidCoinbaseTx == "invalid-coinbase-tx", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX")
	check(mining.ErrorCodeSetCustomMiningJobInvalidCoinbaseTxVersion == "invalid-coinbase-tx-version", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_VERSION")
	check(mining.ErrorCodeSetCustomMiningJobInvalidCoinbasePrefix == "invalid-coinbase-prefix", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_PREFIX")
	check(mining.ErrorCodeSetCustomMiningJobInvalidCoinbaseTxInputNSequence == "invalid-coinbase-tx-input-n-sequence", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_INPUT_N_SEQUENCE")
	check(mining.ErrorCodeSetCustomMiningJobInvalidCoinbaseTxOutputs == "invalid-coinbase-tx-outputs", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_OUTPUTS")
	check(mining.ErrorCodeSetCustomMiningJobInvalidCoinbaseTxLocktime == "invalid-coinbase-tx-locktime", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_COINBASE_TX_LOCKTIME")
	check(mining.ErrorCodeSetCustomMiningJobInvalidMerklePath == "invalid-merkle-path", "mining_sv2::ERROR_CODE_SET_CUSTOM_MINING_JOB_INVALID_MERKLE_PATH")
	check(tdp.MessageTypeCoinbaseOutputConstraints == 0x70, "template_distribution_sv2::MESSAGE_TYPE_COINBASE_OUTPUT_CONSTRAINTS")
	check(tdp.MessageTypeNewTemplate == 0x71, "template_distribution_sv2::MESSAGE_TYPE_NEW_TEMPLATE")
	check(tdp.MessageTypeSetNewPrevHash == 0x72, "template_distribution_sv2::MESSAGE_TYPE_SET_NEW_PREV_HASH")
	check(tdp.MessageTypeRequestTransactionData == 0x73, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA")
	check(tdp.MessageTypeRequestTransactionDataSuccess == 0x74, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_SUCCESS")
	check(tdp.MessageTypeRequestTransactionDataError == 0x75, "template_distribution_sv2::MESSAGE_TYPE_REQUEST_TRANSACTION_DATA_ERROR")
	check(tdp.MessageTypeSubmitSolution == 0x76, "template_distribution_sv2::MESSAGE_TYPE_SUBMIT_SOLUTION")
	check(tdp.ErrorCodeRequestTransactionDataStaleTemplateId == "stale-template-id", "template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_STALE_TEMPLATE_ID")
	check(tdp.ErrorCodeRequestTransactionDataTemplateIdNotFound == "template-id-not-found", "template_distribution_sv2::ERROR_CODE_REQUEST_TRANSACTION_DATA_TEMPLATE_ID_NOT_FOUND")
	check(jdp.MessageTypeAllocateMiningJobToken == 0x50, "job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN")
	check(jdp.MessageTypeAllocateMiningJobTokenSuccess == 0x51, "job_declaration_sv2::MESSAGE_TYPE_ALLOCATE_MINING_JOB_TOKEN_SUCCESS")
	check(jdp.MessageTypeProvideMissingTransactions == 0x55, "job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS")
	check(jdp.MessageTypeProvideMissingTransactionsSuccess == 0x56, "job_declaration_sv2::MESSAGE_TYPE_PROVIDE_MISSING_TRANSACTIONS_SUCCESS")
	check(jdp.MessageTypeDeclareMiningJob == 0x57, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB")
	check(jdp.MessageTypeDeclareMiningJobSuccess == 0x58, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_SUCCESS")
	check(jdp.MessageTypeDeclareMiningJobError == 0x59, "job_declaration_sv2::MESSAGE_TYPE_DECLARE_MINING_JOB_ERROR")
	check(jdp.MessageTypePushSolution == 0x60, "job_declaration_sv2::MESSAGE_TYPE_PUSH_SOLUTION")
	check(jdp.ErrorCodeDeclareMiningJobInvalidMiningJobToken == "invalid-mining-job-token", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_MINING_JOB_TOKEN")
	check(jdp.ErrorCodeDeclareMiningJobMissingTxs == "missing-txs", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_MISSING_TXS")
	check(jdp.ErrorCodeDeclareMiningJobInvalidCoinbaseTx == "invalid-coinbase-tx", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX")
	check(jdp.ErrorCodeDeclareMiningJobInvalidCoinbaseTxInput == "invalid-coinbase-tx-input", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_COINBASE_TX_INPUT")
	check(jdp.ErrorCodeDeclareMiningJobInternalError == "internal-error", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INTERNAL_ERROR")
	check(jdp.ErrorCodeDeclareMiningJobStaleChainTip == "stale-chain-tip", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_STALE_CHAIN_TIP")
	check(jdp.ErrorCodeDeclareMiningJobInvalidJob == "invalid-job", "job_declaration_sv2::ERROR_CODE_DECLARE_MINING_JOB_INVALID_JOB")
	ext := sv2.Sv2ExtensionsConstants()
	check(ext.ExtensionTypeExtensionsNegotiation == 0x0001, "extensions_sv2::EXTENSION_TYPE_EXTENSIONS_NEGOTIATION")
	check(ext.ExtensionTypeWorkerHashrateTracking == 0x0002, "extensions_sv2::EXTENSION_TYPE_WORKER_HASHRATE_TRACKING")
	check(ext.MessageTypeRequestExtensions == 0x00, "extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS")
	check(ext.MessageTypeRequestExtensionsSuccess == 0x01, "extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS_SUCCESS")
	check(ext.MessageTypeRequestExtensionsError == 0x02, "extensions_sv2::MESSAGE_TYPE_REQUEST_EXTENSIONS_ERROR")
	check(ext.TlvFieldTypeUserIdentity == 0x01, "extensions_sv2::TLV_FIELD_TYPE_USER_IDENTITY")
	check(ext.MaxUserIdentityLength == 32, "extensions_sv2::MAX_USER_IDENTITY_LENGTH")

	// --- the user identity of Worker-Specific Hashrate Tracking ---

	userIdentity := func(identity *sv2.Sv2UserIdentity, err error) *sv2.Sv2UserIdentity {
		t.Helper()
		if err != nil {
			t.Fatalf("a user identity was refused: %v", err)
		}
		t.Cleanup(identity.Destroy)
		return identity
	}
	// The reason a user identity is refused with.
	identityRefused := func(_ *sv2.Sv2UserIdentity, err error, what string) string {
		t.Helper()
		var invalid *sv2.Sv2UserIdentityErrorInvalidUserIdentity
		if !errors.As(err, &invalid) {
			t.Fatalf("%s: expected InvalidUserIdentity, got %v", what, err)
		}
		return invalid.Reason
	}
	identity := userIdentity(sv2.NewSv2UserIdentity("Worker_001"))
	check(identity.AsStr() == "Worker_001", "the string of a user identity")
	check(bytes.Equal(identity.AsBytes(), []byte("Worker_001")), "the bytes of a user identity")
	check(identity.Len() == 10, "the length of a user identity")
	check(!identity.IsEmpty(), "a user identity of 10 bytes is empty")
	identity = userIdentity(sv2.Sv2UserIdentityFromBytes([]byte("Worker_123")))
	check(identity.AsStr() == "Worker_123", "the string of a user identity from bytes")
	check(bytes.Equal(identity.AsBytes(), []byte("Worker_123")), "the bytes of a user identity from bytes")
	check(identity.Len() == 10, "the length of a user identity from bytes")
	check(!identity.IsEmpty(), "a user identity from 10 bytes is empty")
	identity = userIdentity(sv2.NewSv2UserIdentity(""))
	check(identity.IsEmpty(), "a user identity of no bytes is not empty")
	check(identity.Len() == 0, "the length of an empty user identity")
	check(userIdentity(sv2.Sv2UserIdentityFromBytes([]byte{})).IsEmpty(), "a user identity from no bytes is not empty")
	check(userIdentity(sv2.NewSv2UserIdentity(strings.Repeat("x", 32))).Len() == 32, "a user identity of 32 characters")
	check(userIdentity(sv2.Sv2UserIdentityFromBytes(bytes.Repeat([]byte("x"), 32))).Len() == 32, "a user identity of 32 bytes")
	identity, err = sv2.NewSv2UserIdentity(strings.Repeat("x", 33))
	check(identityRefused(identity, err, "a user identity of 33 characters") == "UserIdentity exceeds 32 bytes", "the reason of a user identity of 33 characters")
	identity, err = sv2.Sv2UserIdentityFromBytes(bytes.Repeat([]byte("x"), 33))
	check(identityRefused(identity, err, "a user identity of 33 bytes") == "UserIdentity exceeds 32 bytes", "the reason of a user identity of 33 bytes")
	identity, err = sv2.NewSv2UserIdentity("w\u00f6rker")
	check(identityRefused(identity, err, "a user identity that is not ASCII") == "UserIdentity holds a byte that is not printable ASCII", "the reason of a user identity that is not ASCII")
	check(userIdentity(sv2.Sv2UserIdentityFromBytes([]byte{0x77, 0x20, 0x7E})).AsStr() == "w ~", "a user identity of the first and last printable bytes")
	for _, b := range []byte{0x1F, 0x7F} {
		identity, err = sv2.Sv2UserIdentityFromBytes([]byte{0x77, b})
		check(identityRefused(identity, err, "a user identity with a byte that is not printable") == "UserIdentity holds a byte that is not printable ASCII", "the reason of a user identity with a byte that is not printable")
	}
}
