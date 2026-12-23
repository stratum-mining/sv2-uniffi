package sv2_test

import (
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestImportSmoke(t *testing.T) {
	initiator, err := sv2.Sv2CodecStateNewInitiator(authorityPublicKey())
	if err != nil {
		t.Fatalf("Sv2CodecStateNewInitiator failed: %v", err)
	}
	if initiator == nil {
		t.Fatal("Sv2CodecStateNewInitiator returned nil")
	}
	defer initiator.Destroy()

	encoder := sv2.NewSv2Encoder()
	if encoder == nil {
		t.Fatal("NewSv2Encoder returned nil")
	}
	defer encoder.Destroy()

	decoder := sv2.NewSv2Decoder()
	if decoder == nil {
		t.Fatal("NewSv2Decoder returned nil")
	}
	defer decoder.Destroy()

	setupMsg := makeSetupConnectionMessage("test.example.com", 4444)
	setupVariant, ok := setupMsg.(sv2.Sv2MessageSetupConnection)
	if !ok {
		t.Fatalf("expected Sv2MessageSetupConnection variant, got %T", setupMsg)
	}
	if setupVariant.Message.EndpointHost != "test.example.com" {
		t.Fatalf("unexpected endpoint host: got %q, want %q", setupVariant.Message.EndpointHost, "test.example.com")
	}

	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 10, 256, 0, testSeed(t))
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	if allocator == nil {
		t.Fatal("NewSv2ExtranonceAllocator returned nil")
	}
	defer allocator.Destroy()

	extendedPrefix, err := allocator.AllocateExtended(4)
	if err != nil {
		t.Fatalf("AllocateExtended failed: %v", err)
	}
	defer extendedPrefix.Destroy()
	isEmpty, err := extendedPrefix.IsEmpty()
	if err != nil {
		t.Fatalf("extendedPrefix.IsEmpty failed: %v", err)
	}
	if isEmpty {
		t.Fatal("extended extranonce prefix was unexpectedly empty")
	}

	standardPrefix, err := allocator.AllocateStandard()
	if err != nil {
		t.Fatalf("AllocateStandard failed: %v", err)
	}
	defer standardPrefix.Destroy()
	isEmpty, err = standardPrefix.IsEmpty()
	if err != nil {
		t.Fatalf("standardPrefix.IsEmpty failed: %v", err)
	}
	if isEmpty {
		t.Fatal("standard extranonce prefix was unexpectedly empty")
	}

	if got := sv2.Sv2ExtranonceBytesNeeded(256); got != 1 {
		t.Fatalf("Sv2ExtranonceBytesNeeded(256) = %d, want 1", got)
	}
}
