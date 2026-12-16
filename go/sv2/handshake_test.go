package sv2_test

import "testing"

func TestHandshake(t *testing.T) {
	hs := completeHandshake(t)
	defer hs.Destroy()

	initComplete, err := hs.initiator.HandshakeComplete()
	if err != nil {
		t.Fatalf("initiator.HandshakeComplete returned error: %v", err)
	}
	if !initComplete {
		t.Fatal("initiator did not report a completed handshake")
	}

	respComplete, err := hs.responder.HandshakeComplete()
	if err != nil {
		t.Fatalf("responder.HandshakeComplete returned error: %v", err)
	}
	if !respComplete {
		t.Fatal("responder did not report a completed handshake")
	}
}
