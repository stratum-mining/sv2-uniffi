package sv2_test

import (
	"bytes"
	"errors"
	"math"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestErrorHandling(t *testing.T) {
	if _, err := sv2.Sv2CodecStateNewInitiator([]byte("too_short")); !errors.Is(err, sv2.ErrSv2CodecErrorBadKey) {
		t.Fatalf("expected ErrSv2CodecErrorBadKey for initiator key, got %v", err)
	}

	if _, err := sv2.Sv2CodecStateNewResponderWithAuthority([]byte("bad_private"), 86400); !errors.Is(err, sv2.ErrSv2CodecErrorBadKey) {
		t.Fatalf("expected ErrSv2CodecErrorBadKey for responder private key, got %v", err)
	}

	responder, err := sv2.Sv2CodecStateNewResponderWithAuthority(authorityPrivateKey(), 86400)
	if err != nil {
		t.Fatalf("Sv2CodecStateNewResponderWithAuthority failed: %v", err)
	}
	defer responder.Destroy()

	if _, err := responder.Step1([]byte{0x00, 0x01, 0x02}); !errors.Is(err, sv2.ErrSv2CodecErrorBadInitiatorFrame) {
		t.Fatalf("expected ErrSv2CodecErrorBadInitiatorFrame for Step1, got %v", err)
	}

	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 10, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	defer allocator.Destroy()

	if _, err := allocator.AllocateExtended(10); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorInvalidRollableSize) {
		t.Fatalf("expected ErrSv2ExtranonceAllocatorErrorInvalidRollableSize, got %v", err)
	}
}

func TestSessionEnds(t *testing.T) {
	message := makeSetupConnectionSuccessMessage(2, 0)

	// Nothing is encoded or read before the handshake is complete.
	initiator, err := sv2.Sv2CodecStateNewInitiator(authorityPublicKey())
	if err != nil {
		t.Fatalf("Sv2CodecStateNewInitiator failed: %v", err)
	}
	defer initiator.Destroy()
	encoder := sv2.NewSv2Encoder()
	defer encoder.Destroy()
	if _, err := encoder.Encode(message, initiator); !errors.Is(err, sv2.ErrSv2CodecErrorNotInTransportMode) {
		t.Fatalf("expected NotInTransportMode for Encode before the handshake, got %v", err)
	}
	decoder := sv2.NewSv2Decoder()
	defer decoder.Destroy()
	bufferSize, _ := decoder.BufferSize()
	if _, err := decoder.TryDecode(make([]byte, bufferSize), initiator); !errors.Is(err, sv2.ErrSv2CodecErrorNotInTransportMode) {
		t.Fatalf("expected NotInTransportMode for TryDecode before the handshake, got %v", err)
	}

	// A handshake step that fails ends the handshake: the reply as the responder sent it
	// is refused afterwards.
	responder, err := sv2.Sv2CodecStateNewResponderWithAuthority(authorityPrivateKey(), 86400)
	if err != nil {
		t.Fatalf("Sv2CodecStateNewResponderWithAuthority failed: %v", err)
	}
	defer responder.Destroy()
	step0, err := initiator.Step0()
	if err != nil {
		t.Fatalf("Step0 failed: %v", err)
	}
	step1, err := responder.Step1(step0)
	if err != nil {
		t.Fatalf("Step1 failed: %v", err)
	}
	tamperedStep1 := append([]byte{}, step1...)
	tamperedStep1[100] ^= 1
	if _, err := initiator.Step2(tamperedStep1); !errors.Is(err, sv2.ErrSv2CodecErrorFailedHandshakeStep2) {
		t.Fatalf("expected FailedHandshakeStep2 for a tampered reply, got %v", err)
	}
	if _, err := initiator.Step2(step1); !errors.Is(err, sv2.ErrSv2CodecErrorFailedHandshakeStep2) {
		t.Fatalf("expected FailedHandshakeStep2 after a failed step, got %v", err)
	}
	if done, err := initiator.HandshakeComplete(); err != nil || done {
		t.Fatalf("HandshakeComplete() after a failed step = (%v, %v), want (false, nil)", done, err)
	}

	// A frame that fails to decrypt ends the session for reading: the frame as it was
	// sent is refused afterwards.
	handshake := completeHandshake(t)
	defer handshake.Destroy()
	frame, err := encoder.Encode(message, handshake.initiator)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	tamperedFrame := append([]byte{}, frame...)
	tamperedFrame[0] ^= 1
	for _, stream := range [][]byte{tamperedFrame, frame} {
		fresh := sv2.NewSv2Decoder()
		_, err := decodeFrame(fresh, stream, handshake.responder)
		fresh.Destroy()
		if !errors.Is(err, sv2.ErrSv2CodecErrorFailedToDecryptFrame) {
			t.Fatalf("expected FailedToDecryptFrame, got %v", err)
		}
	}
}

func TestMessagesTheCratesRefuse(t *testing.T) {
	handshake := completeHandshake(t)
	defer handshake.Destroy()
	encoder := sv2.NewSv2Encoder()
	defer encoder.Destroy()

	setupConnection := func(protocol uint8, vendor string) sv2.Sv2Message {
		message := makeSetupConnection("pool.example.com", 3333)
		message.Protocol = protocol
		message.Vendor = vendor
		return sv2.Sv2MessageSetupConnection{Message: message}
	}
	expectMessageError := func(what string, message sv2.Sv2Message, reason error) {
		t.Helper()
		_, err := encoder.Encode(message, handshake.initiator)
		var refused *sv2.Sv2CodecErrorSv2MessagesError
		if !errors.As(err, &refused) || !errors.Is(refused.Error_, reason) {
			t.Fatalf("%s: expected %v, got %v", what, reason, err)
		}
	}
	expectMessageError("string with a control character", setupConnection(0, "Min\ner"), sv2.ErrSv2MessageErrorFailedToSerializeString)
	expectMessageError("string outside ASCII", setupConnection(0, "Minér"), sv2.ErrSv2MessageErrorFailedToSerializeString)
	merklePath := make([][]byte, 256)
	for i := range merklePath {
		merklePath[i] = repeatedByte(0x00, 32)
	}
	expectMessageError("sequence longer than its type allows", sv2.Sv2MessageNewExtendedMiningJob{
		Message: sv2.NewExtendedMiningJob{
			VersionRollingAllowed: true,
			MerklePath:            merklePath,
			CoinbaseTxPrefix:      []byte{},
			CoinbaseTxSuffix:      []byte{},
		},
	}, sv2.ErrSv2MessageErrorFailedToSerializeByteArray)

	for _, hashrate := range []float32{float32(math.NaN()), float32(math.Inf(1)), -1.0, float32(math.Copysign(0, -1))} {
		message := sv2.Sv2MessageUpdateChannel{
			Message: sv2.UpdateChannel{ChannelId: 1, NominalHashRate: hashrate, MaxTarget: repeatedByte(0xff, 32)},
		}
		if _, err := encoder.Encode(message, handshake.initiator); !errors.Is(err, sv2.ErrSv2CodecErrorFailedToConvertMessageToFrame) {
			t.Fatalf("expected FailedToConvertMessageToFrame for a nominal hash rate of %v, got %v", hashrate, err)
		}
	}

	// A protocol the crate has no name for is encoded and decoded as it is.
	frame, err := encoder.Encode(setupConnection(0x7f, "Miner"), handshake.initiator)
	if err != nil {
		t.Fatalf("Encode failed after the refused messages: %v", err)
	}
	decoded, ok := decodeFromStream(t, frame, handshake.responder).(sv2.Sv2MessageSetupConnection)
	if !ok || decoded.Message.Protocol != 0x7f {
		t.Fatalf("a protocol the crate has no name for did not round trip: %+v", decoded)
	}
}

func TestFrameLongerThanAChunk(t *testing.T) {
	// A frame longer than a chunk is read a chunk at a time, and the decoder then asks
	// for the next encrypted header.
	handshake := completeHandshake(t)
	defer handshake.Destroy()
	encoder := sv2.NewSv2Encoder()
	defer encoder.Destroy()
	transaction := repeatedByte(0xab, 200_000)
	frame, err := encoder.Encode(sv2.Sv2MessageRequestTransactionDataSuccess{
		Message: sv2.RequestTransactionDataSuccess{TemplateId: 1, ExcessData: []byte{}, TransactionList: [][]byte{transaction}},
	}, handshake.initiator)
	if err != nil {
		t.Fatalf("Encode failed: %v", err)
	}
	decoder := sv2.NewSv2Decoder()
	defer decoder.Destroy()
	offset, rounds := 0, 0
	var decoded sv2.Sv2Message
	for decoded == nil {
		size, err := decoder.BufferSize()
		if err != nil || size < 1 || size > 65535 {
			t.Fatalf("BufferSize() = (%d, %v), want between 1 and 65535", size, err)
		}
		chunk := frame[offset : offset+int(size)]
		offset += int(size)
		rounds++
		message, err := decoder.TryDecode(chunk, handshake.responder)
		if err == nil {
			decoded = message
		} else if !errors.Is(err, sv2.ErrSv2CodecErrorMissingBytes) {
			t.Fatalf("TryDecode failed: %v", err)
		}
	}
	if offset != len(frame) || rounds < 4 {
		t.Fatalf("a frame of %d bytes was read in %d rounds up to %d", len(frame), rounds, offset)
	}
	success, ok := decoded.(sv2.Sv2MessageRequestTransactionDataSuccess)
	if !ok || len(success.Message.TransactionList) != 1 || !bytes.Equal(success.Message.TransactionList[0], transaction) {
		t.Fatal("a frame longer than a chunk did not round trip")
	}
	if size, err := decoder.BufferSize(); err != nil || size != 22 {
		t.Fatalf("BufferSize() after a frame = (%d, %v), want (22, nil)", size, err)
	}
}
