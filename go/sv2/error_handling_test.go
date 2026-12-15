package sv2_test

import (
	"errors"
	"testing"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

func TestErrorHandling(t *testing.T) {
	if _, err := sv2.Sv2CodecStateNewInitiator([]byte("too_short")); !errors.Is(err, sv2.ErrSv2CodecErrorBadKey) {
		t.Fatalf("expected ErrSv2CodecErrorBadKey for initiator key, got %v", err)
	}

	if _, err := sv2.Sv2CodecStateNewResponder([]byte("bad_public"), authorityPrivateKey(), 86400); !errors.Is(err, sv2.ErrSv2CodecErrorBadKey) {
		t.Fatalf("expected ErrSv2CodecErrorBadKey for responder public key, got %v", err)
	}

	if _, err := sv2.Sv2CodecStateNewResponder(authorityPublicKey(), []byte("bad_private"), 86400); !errors.Is(err, sv2.ErrSv2CodecErrorBadKey) {
		t.Fatalf("expected ErrSv2CodecErrorBadKey for responder private key, got %v", err)
	}

	responder, err := sv2.Sv2CodecStateNewResponder(authorityPublicKey(), authorityPrivateKey(), 86400)
	if err != nil {
		t.Fatalf("Sv2CodecStateNewResponder failed: %v", err)
	}
	defer responder.Destroy()

	if _, err := responder.Step1([]byte{0x00, 0x01, 0x02}); !errors.Is(err, sv2.ErrSv2CodecErrorBadInitiatorFrame) {
		t.Fatalf("expected ErrSv2CodecErrorBadInitiatorFrame for Step1, got %v", err)
	}

	allocator, err := sv2.NewSv2ExtranonceAllocator([]byte{0xff}, 10, 256)
	if err != nil {
		t.Fatalf("NewSv2ExtranonceAllocator failed: %v", err)
	}
	defer allocator.Destroy()

	if _, err := allocator.AllocateExtended(10); !errors.Is(err, sv2.ErrSv2ExtranonceAllocatorErrorInvalidRollableSize) {
		t.Fatalf("expected ErrSv2ExtranonceAllocatorErrorInvalidRollableSize, got %v", err)
	}
}
