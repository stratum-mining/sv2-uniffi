package sv2_test

import (
	"bytes"
	"crypto/rand"
	"errors"
	"fmt"
	"reflect"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

const (
	satsAvailableInTemplate = uint64(5_000_000_000)
	clientSearchSpaceBytes  = uint16(20)
)

// testSeed draws the 16 bytes an extranonce allocator derives its prefixes from.
func testSeed(t *testing.T) []byte {
	t.Helper()
	seed := make([]byte, 16)
	if _, err := rand.Read(seed); err != nil {
		t.Fatalf("rand.Read failed: %v", err)
	}
	return seed
}

func repeatedByte(b byte, count int) []byte {
	return bytes.Repeat([]byte{b}, count)
}

func authorityPublicKey() []byte {
	return []byte{
		36, 238, 60, 56, 4, 161, 170, 164,
		192, 59, 128, 234, 25, 247, 165, 134,
		60, 145, 110, 137, 148, 183, 219, 148,
		163, 186, 215, 238, 9, 43, 108, 231,
	}
}

func authorityPrivateKey() []byte {
	return []byte{
		101, 153, 94, 177, 150, 49, 244, 120,
		164, 111, 250, 92, 241, 229, 69, 9,
		30, 254, 149, 14, 174, 172, 116, 130,
		255, 220, 6, 235, 106, 137, 246, 151,
	}
}

type completedHandshake struct {
	initiator *sv2.Sv2CodecState
	responder *sv2.Sv2CodecState
}

func (h *completedHandshake) Destroy() {
	if h.initiator != nil {
		h.initiator.Destroy()
	}
	if h.responder != nil {
		h.responder.Destroy()
	}
}

func completeHandshake(t *testing.T) *completedHandshake {
	t.Helper()

	initiator, err := sv2.Sv2CodecStateNewInitiator(authorityPublicKey())
	if err != nil {
		t.Fatalf("Sv2CodecStateNewInitiator failed: %v", err)
	}

	responder, err := sv2.Sv2CodecStateNewResponderWithAuthority(authorityPrivateKey(), 86400)
	if err != nil {
		initiator.Destroy()
		t.Fatalf("Sv2CodecStateNewResponderWithAuthority failed: %v", err)
	}

	step0Frame, err := initiator.Step0()
	if err != nil {
		initiator.Destroy()
		responder.Destroy()
		t.Fatalf("Step0 failed: %v", err)
	}
	if len(step0Frame) == 0 {
		t.Fatal("handshake Step0 returned an empty frame")
	}

	step1Frame, err := responder.Step1(step0Frame)
	if err != nil {
		initiator.Destroy()
		responder.Destroy()
		t.Fatalf("Step1 failed: %v", err)
	}
	if len(step1Frame) == 0 {
		t.Fatal("handshake Step1 returned an empty frame")
	}

	if _, err := initiator.Step2(step1Frame); err != nil {
		initiator.Destroy()
		responder.Destroy()
		t.Fatalf("Step2 failed: %v", err)
	}

	initDone, err := initiator.HandshakeComplete()
	if err != nil || !initDone {
		t.Fatalf("initiator handshake did not complete (done=%v, err=%v)", initDone, err)
	}

	respDone, err := responder.HandshakeComplete()
	if err != nil || !respDone {
		t.Fatalf("responder handshake did not complete (done=%v, err=%v)", respDone, err)
	}

	return &completedHandshake{
		initiator: initiator,
		responder: responder,
	}
}

func makeSetupConnection(endpointHost string, endpointPort uint16) sv2.SetupConnection {
	return sv2.SetupConnection{
		Protocol:        1,
		MinVersion:      2,
		MaxVersion:      2,
		Flags:           0,
		EndpointHost:    endpointHost,
		EndpointPort:    endpointPort,
		Vendor:          "Test Miner",
		HardwareVersion: "v1.0",
		Firmware:        "test-1.0.0",
		DeviceId:        "test-device",
	}
}

func makeSetupConnectionMessage(endpointHost string, endpointPort uint16) sv2.Sv2Message {
	return sv2.Sv2MessageSetupConnection{
		Message: makeSetupConnection(endpointHost, endpointPort),
	}
}

func makeSetupConnectionSuccessMessage(usedVersion uint16, flags uint32) sv2.Sv2Message {
	return sv2.Sv2MessageSetupConnectionSuccess{
		Message: sv2.SetupConnectionSuccess{
			UsedVersion: usedVersion,
			Flags:       flags,
		},
	}
}

func decodeFrame(
	decoder *sv2.Sv2Decoder,
	stream []byte,
	state *sv2.Sv2CodecState,
) (sv2.Sv2Message, error) {
	offset := 0
	const maxIterations = 16

	for iteration := 0; iteration < maxIterations; iteration++ {
		bufSize, err := decoder.BufferSize()
		if err != nil {
			return nil, fmt.Errorf("decoder.BufferSize failed: %w", err)
		}

		var chunk []byte
		if bufSize > 0 {
			end := offset + int(bufSize)
			if end > len(stream) {
				return nil, fmt.Errorf("decoder requested %d bytes at offset %d (stream len %d)", bufSize, offset, len(stream))
			}
			chunk = stream[offset:end]
			offset = end
		}

		msg, err := decoder.TryDecode(chunk, state)
		if err == nil {
			if offset != len(stream) {
				return nil, fmt.Errorf("unconsumed bytes remaining after frame decode: offset=%d len=%d", offset, len(stream))
			}
			return msg, nil
		}
		if errors.Is(err, sv2.ErrSv2CodecErrorMissingBytes) {
			continue
		}
		return nil, fmt.Errorf("decoder.TryDecode failed: %w", err)
	}

	return nil, fmt.Errorf("decoder did not produce a message within %d iterations", maxIterations)
}

func decodeFromStreamWithDecoder(
	t *testing.T,
	decoder *sv2.Sv2Decoder,
	stream []byte,
	state *sv2.Sv2CodecState,
) sv2.Sv2Message {
	t.Helper()

	msg, err := decodeFrame(decoder, stream, state)
	if err != nil {
		t.Fatal(err)
	}
	return msg
}

func decodeFromStream(t *testing.T, stream []byte, state *sv2.Sv2CodecState) sv2.Sv2Message {
	t.Helper()

	decoder := sv2.NewSv2Decoder()
	defer decoder.Destroy()

	return decodeFromStreamWithDecoder(t, decoder, stream, state)
}

func encodeThenDecode(
	t *testing.T,
	message sv2.Sv2Message,
	encoderState *sv2.Sv2CodecState,
	decoderState *sv2.Sv2CodecState,
) sv2.Sv2Message {
	t.Helper()

	encoder := sv2.NewSv2Encoder()
	defer encoder.Destroy()

	frame, err := encoder.Encode(message, encoderState)
	if err != nil {
		t.Fatalf("encoder.Encode failed: %v", err)
	}
	if len(frame) == 0 {
		t.Fatal("encoder produced an empty frame")
	}

	return decodeFromStream(t, frame, decoderState)
}

func coinbaseTxOutputsBytes() []byte {
	return []byte{
		0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170,
		33, 169, 237, 226, 246, 28, 63, 113, 209, 222,
		253, 63, 169, 153, 223, 163, 105, 83, 117, 92,
		105, 6, 137, 121, 153, 98, 180, 139, 235, 216,
		54, 151, 78, 140, 249,
	}
}

func prevHashBytes() []byte {
	return []byte{
		200, 53, 253, 129, 214, 31, 43, 84,
		179, 58, 58, 76, 128, 213, 24, 53,
		38, 144, 205, 88, 172, 20, 251, 22,
		217, 141, 21, 221, 21, 0, 0, 0,
	}
}

func targetBytes() []byte {
	return []byte{
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 0, 0, 0, 0, 0,
		0, 0, 0, 174, 119, 3, 0, 0,
	}
}

func customMiningJobCoinbaseOutputsBytes() []byte {
	return []byte{
		2, 0, 242, 5, 42, 1, 0, 0, 0, 22, 0, 20,
		235, 225, 183, 220, 194, 147, 204, 170, 14, 231,
		67, 168, 111, 137, 223, 130, 88, 194, 8, 252,
		0, 0, 0, 0, 0, 0, 0, 0, 38, 106, 36, 170,
		33, 169, 237, 226, 246, 28, 63, 113, 209, 222,
		253, 63, 169, 153, 223, 163, 105, 83, 117, 92,
		105, 6, 137, 121, 153, 98, 180, 139, 235, 216,
		54, 151, 78, 140, 249,
	}
}

func makeTemplate(futureTemplate bool) sv2.NewTemplate {
	return sv2.NewTemplate{
		TemplateId:               1,
		FutureTemplate:           futureTemplate,
		Version:                  536870912,
		CoinbaseTxVersion:        2,
		CoinbasePrefix:           repeatedByte(0x00, 32),
		CoinbaseTxInputSequence:  4294967295,
		CoinbaseTxValueRemaining: satsAvailableInTemplate,
		CoinbaseTxOutputsCount:   1,
		CoinbaseTxOutputs:        coinbaseTxOutputsBytes(),
		CoinbaseTxLocktime:       0,
		MerklePath:               [][]byte{},
	}
}

func makeTxOutput() sv2.TxOutput {
	return sv2.TxOutput{
		Value: satsAvailableInTemplate,
		ScriptPubkey: []byte{
			0, 20, 235, 225, 183, 220, 194, 147,
			204, 170, 14, 231, 67, 168, 111, 137,
			223, 130, 88, 194, 8, 252,
		},
	}
}

func makeSetNewPrevHash(ntime uint32) sv2.SetNewPrevHashTemplateDistribution {
	return sv2.SetNewPrevHashTemplateDistribution{
		TemplateId: 1,
		PrevHash:   prevHashBytes(),
		NtimeStart: ntime,
		Nbits:      503543726,
		Target:     targetBytes(),
	}
}

func makeSetCustomMiningJob(ntime uint32) sv2.SetCustomMiningJob {
	return sv2.SetCustomMiningJob{
		ChannelId:                1,
		RequestId:                1,
		MiningJobToken:           []byte{},
		Version:                  536870912,
		PrevHash:                 prevHashBytes(),
		NtimeStart:               ntime,
		Nbits:                    503543726,
		CoinbaseTxVersion:        2,
		CoinbasePrefix:           repeatedByte(0x00, 32),
		CoinbaseTxInputNsequence: 4294967295,
		CoinbaseTxOutputs:        customMiningJobCoinbaseOutputsBytes(),
		CoinbaseTxLocktime:       0,
		MerklePath:               [][]byte{},
	}
}

// some unwraps an optional object a call returned, and fails the call when there is none.
func some[T any](object **T, err error) (*T, error) {
	if err != nil {
		return nil, err
	}
	if object == nil {
		return nil, errors.New("no object returned")
	}
	return *object, nil
}

// variantOf returns the variant V of the error enum behind err, or nil.
func variantOf[V any](err error) *V {
	for ; err != nil; err = errors.Unwrap(err) {
		if variant, ok := any(err).(*V); ok {
			return variant
		}
	}
	return nil
}

// hasErrorCode reports whether err is the variant V and carries errorCode in its ErrorCode
// field.
func hasErrorCode[V any](err error, errorCode string) bool {
	variant := variantOf[V](err)
	return variant != nil && reflect.ValueOf(*variant).FieldByName("ErrorCode").String() == errorCode
}

// wrapsError reports whether err is the variant V and the error in its Error_ field is inner.
func wrapsError[V any](err error, inner error) bool {
	variant := variantOf[V](err)
	if variant == nil {
		return false
	}
	wrapped, _ := reflect.ValueOf(*variant).FieldByName("Error_").Interface().(error)
	return errors.Is(wrapped, inner)
}
