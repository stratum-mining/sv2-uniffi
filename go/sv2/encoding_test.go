package sv2_test

import (
	"fmt"
	"sync"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestEncodingAndDecoding(t *testing.T) {
	hs := completeHandshake(t)
	defer hs.Destroy()

	setupMsg := makeSetupConnectionMessage("test.example.com", 4444)
	decodedSetupMsg := encodeThenDecode(t, setupMsg, hs.initiator, hs.responder)

	setupVariant, ok := decodedSetupMsg.(sv2.Sv2MessageSetupConnection)
	if !ok {
		t.Fatalf("expected Sv2MessageSetupConnection, got %T", decodedSetupMsg)
	}
	got := setupVariant.Message
	if got.EndpointHost != "test.example.com" {
		t.Fatalf("EndpointHost = %q, want %q", got.EndpointHost, "test.example.com")
	}
	if got.EndpointPort != 4444 {
		t.Fatalf("EndpointPort = %d, want 4444", got.EndpointPort)
	}
	if got.Vendor != "Test Miner" {
		t.Fatalf("Vendor = %q, want %q", got.Vendor, "Test Miner")
	}
	if got.HardwareVersion != "v1.0" {
		t.Fatalf("HardwareVersion = %q, want %q", got.HardwareVersion, "v1.0")
	}
	if got.Firmware != "test-1.0.0" {
		t.Fatalf("Firmware = %q, want %q", got.Firmware, "test-1.0.0")
	}
	if got.DeviceId != "test-device" {
		t.Fatalf("DeviceId = %q, want %q", got.DeviceId, "test-device")
	}

	successMsg := makeSetupConnectionSuccessMessage(got.MaxVersion, got.Flags)
	decodedSuccessMsg := encodeThenDecode(t, successMsg, hs.responder, hs.initiator)

	successVariant, ok := decodedSuccessMsg.(sv2.Sv2MessageSetupConnectionSuccess)
	if !ok {
		t.Fatalf("expected Sv2MessageSetupConnectionSuccess, got %T", decodedSuccessMsg)
	}
	if successVariant.Message.UsedVersion != 2 {
		t.Fatalf("UsedVersion = %d, want 2", successVariant.Message.UsedVersion)
	}
	if successVariant.Message.Flags != 0 {
		t.Fatalf("Flags = %d, want 0", successVariant.Message.Flags)
	}

	encoder := sv2.NewSv2Encoder()
	defer encoder.Destroy()

	encodedFrame, err := encoder.Encode(setupMsg, hs.initiator)
	if err != nil {
		t.Fatalf("encoder.Encode failed: %v", err)
	}
	if len(encodedFrame) == 0 {
		t.Fatal("encoding SetupConnection produced an empty frame")
	}

	decodedStream := decodeFromStream(t, encodedFrame, hs.responder)
	streamVariant, ok := decodedStream.(sv2.Sv2MessageSetupConnection)
	if !ok {
		t.Fatalf("expected Sv2MessageSetupConnection, got %T", decodedStream)
	}
	if streamVariant.Message.EndpointHost != "test.example.com" {
		t.Fatalf("stream decode EndpointHost = %q, want %q", streamVariant.Message.EndpointHost, "test.example.com")
	}
}

func TestConcurrentEncodeAndDecode(t *testing.T) {
	const exchanges = 2000

	hs := completeHandshake(t)
	defer hs.Destroy()

	initiatorEncoder := sv2.NewSv2Encoder()
	defer initiatorEncoder.Destroy()

	inboundFrames := make([][]byte, exchanges)
	for i := 0; i < exchanges; i++ {
		msg := sv2.Sv2MessageSetupConnection{
			Message: sv2.SetupConnection{
				Protocol:        0,
				MinVersion:      2,
				MaxVersion:      2,
				Flags:           uint32(i),
				EndpointHost:    "pool.example.com",
				EndpointPort:    3333,
				Vendor:          "Miner",
				HardwareVersion: "v1",
				Firmware:        "1.0.0",
				DeviceId:        fmt.Sprintf("dev-%d", i),
			},
		}
		frame, err := initiatorEncoder.Encode(msg, hs.initiator)
		if err != nil {
			t.Fatalf("initiator Encode(%d) failed: %v", i, err)
		}
		inboundFrames[i] = frame
	}

	start := make(chan struct{})
	var wg sync.WaitGroup
	wg.Add(2)

	var readerErr error
	go func() {
		defer wg.Done()
		responderDecoder := sv2.NewSv2Decoder()
		defer responderDecoder.Destroy()

		<-start
		for i, frame := range inboundFrames {
			decoded, err := decodeFrame(responderDecoder, frame, hs.responder)
			if err != nil {
				readerErr = fmt.Errorf("frame %d: %w", i, err)
				return
			}
			sc, ok := decoded.(sv2.Sv2MessageSetupConnection)
			if !ok || sc.Message.Flags != uint32(i) {
				readerErr = fmt.Errorf("frame %d mismatch: got %+v", i, decoded)
				return
			}
		}
	}()

	outboundFrames := make([][]byte, exchanges)
	var writerErr error
	go func() {
		defer wg.Done()
		responderEncoder := sv2.NewSv2Encoder()
		defer responderEncoder.Destroy()

		<-start
		for i := 0; i < exchanges; i++ {
			msg := makeSetupConnectionSuccessMessage(2, uint32(i))
			frame, err := responderEncoder.Encode(msg, hs.responder)
			if err != nil {
				writerErr = fmt.Errorf("frame %d Encode: %w", i, err)
				return
			}
			outboundFrames[i] = frame
		}
	}()

	close(start)
	wg.Wait()

	if readerErr != nil {
		t.Fatalf("concurrent reader failed: %v", readerErr)
	}
	if writerErr != nil {
		t.Fatalf("concurrent writer failed: %v", writerErr)
	}

	initiatorDecoder := sv2.NewSv2Decoder()
	defer initiatorDecoder.Destroy()
	for i, frame := range outboundFrames {
		decoded := decodeFromStreamWithDecoder(t, initiatorDecoder, frame, hs.initiator)
		sc, ok := decoded.(sv2.Sv2MessageSetupConnectionSuccess)
		if !ok {
			t.Fatalf("outbound frame %d wrong variant %T", i, decoded)
		}
		if sc.Message.Flags != uint32(i) {
			t.Fatalf("outbound frame %d Flags = %d, want %d", i, sc.Message.Flags, i)
		}
	}
}
