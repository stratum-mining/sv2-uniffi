package sv2_test

import (
	"bytes"
	"errors"
	"testing"
	"time"

	"github.com/stratum-mining/sv2-uniffi/go/sv2"
)

// handshakeWithCertificate runs a handshake against a responder presenting
// `certificate`, and returns the certificate the initiator accepted.
func handshakeWithCertificate(t *testing.T, authorityPubKey, staticPrivKey, certificate []byte) (sv2.Sv2Certificate, error) {
	t.Helper()
	initiator, err := sv2.Sv2CodecStateNewInitiator(authorityPubKey)
	if err != nil {
		t.Fatalf("Sv2CodecStateNewInitiator failed: %v", err)
	}
	defer initiator.Destroy()
	responder, err := sv2.Sv2CodecStateNewResponder(staticPrivKey, certificate)
	if err != nil {
		t.Fatalf("Sv2CodecStateNewResponder failed: %v", err)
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
	accepted, err := initiator.Step2(step1)
	if err != nil {
		return accepted, err
	}
	if done, err := initiator.HandshakeComplete(); err != nil || !done {
		t.Fatalf("HandshakeComplete() = (%v, %v), want (true, nil)", done, err)
	}
	return accepted, nil
}

func TestCertificates(t *testing.T) {
	staticPrivKey := repeatedByte(7, 32)
	otherPrivKey := repeatedByte(9, 32)
	authorityPubKey, err := sv2.Sv2XOnlyPublicKey(authorityPrivateKey())
	if err != nil || !bytes.Equal(authorityPubKey, authorityPublicKey()) {
		t.Fatalf("Sv2XOnlyPublicKey(authority) = (%x, %v)", authorityPubKey, err)
	}
	staticPubKey, err := sv2.Sv2XOnlyPublicKey(staticPrivKey)
	if err != nil {
		t.Fatalf("Sv2XOnlyPublicKey(static) failed: %v", err)
	}
	otherPubKey, err := sv2.Sv2XOnlyPublicKey(otherPrivKey)
	if err != nil {
		t.Fatalf("Sv2XOnlyPublicKey(other) failed: %v", err)
	}
	now := uint32(time.Now().Unix())

	certificate, err := sv2.Sv2CertificateSign(authorityPrivateKey(), staticPubKey, now-60, now+3600)
	if err != nil || len(certificate) != 74 {
		t.Fatalf("Sv2CertificateSign = (%d bytes, %v), want (74 bytes, nil)", len(certificate), err)
	}
	if err := sv2.Sv2CertificateVerify(certificate, staticPubKey, authorityPubKey); err != nil {
		t.Fatalf("Sv2CertificateVerify failed: %v", err)
	}

	// The initiator reports the certificate it accepted.
	accepted, err := handshakeWithCertificate(t, authorityPubKey, staticPrivKey, certificate)
	if err != nil {
		t.Fatalf("handshake with a pre-issued certificate failed: %v", err)
	}
	if !bytes.Equal(accepted.Certificate, certificate) ||
		!bytes.Equal(accepted.ServerStaticPubkey, staticPubKey) ||
		!bytes.Equal(accepted.AuthorityPubkey, authorityPubKey) ||
		accepted.ValidFrom != now-60 || accepted.NotValidAfter != now+3600 {
		t.Fatalf("accepted certificate is not the one the responder presented: %+v", accepted)
	}

	// A certificate issued for another static key does not verify.
	if err := sv2.Sv2CertificateVerify(certificate, otherPubKey, authorityPubKey); !errors.Is(err, sv2.ErrSv2CertificateErrorInvalidSignature) {
		t.Fatalf("expected InvalidSignature for another static key, got %v", err)
	}
	_, err = handshakeWithCertificate(t, authorityPubKey, otherPrivKey, certificate)
	var refused *sv2.Sv2CodecErrorInvalidCertificate
	if !errors.As(err, &refused) || !errors.Is(refused.Error_, sv2.ErrSv2CertificateErrorInvalidSignature) {
		t.Fatalf("expected InvalidCertificate(InvalidSignature), got %v", err)
	}
	if !bytes.Equal(refused.Certificate, certificate) {
		t.Fatalf("the error carries %x, want the certificate the responder sent", refused.Certificate)
	}

	// An expired certificate is refused, and the initiator says so.
	expired, err := sv2.Sv2CertificateSign(authorityPrivateKey(), staticPubKey, now-7200, now-3600)
	if err != nil {
		t.Fatalf("Sv2CertificateSign(expired) failed: %v", err)
	}
	err = sv2.Sv2CertificateCheckValidityWindow(expired, now)
	var expiredErr *sv2.Sv2CertificateErrorExpired
	if !errors.As(err, &expiredErr) || expiredErr.NotValidAfter != now-3600 {
		t.Fatalf("expected Expired with not_valid_after %d, got %v", now-3600, err)
	}
	_, err = handshakeWithCertificate(t, authorityPubKey, staticPrivKey, expired)
	refused = nil
	if !errors.As(err, &refused) || !errors.Is(refused.Error_, sv2.ErrSv2CertificateErrorExpired) {
		t.Fatalf("expected InvalidCertificate(Expired), got %v", err)
	}
	if err := sv2.Sv2CertificateCheckValidityWindow(certificate, now-3600); !errors.Is(err, sv2.ErrSv2CertificateErrorNotYetValid) {
		t.Fatalf("expected NotYetValid before the window starts, got %v", err)
	}

	// A certificate of a version the crate does not know is refused before its signature
	// is looked at.
	otherVersion := append([]byte{}, certificate...)
	otherVersion[0] ^= 1
	err = sv2.Sv2CertificateVerify(otherVersion, staticPubKey, authorityPubKey)
	var unsupported *sv2.Sv2CertificateErrorUnsupportedVersion
	if !errors.As(err, &unsupported) || unsupported.Version != 1 {
		t.Fatalf("expected UnsupportedVersion with version 1, got %v", err)
	}
	_, err = handshakeWithCertificate(t, authorityPubKey, staticPrivKey, otherVersion)
	refused = nil
	if !errors.As(err, &refused) || !errors.Is(refused.Error_, sv2.ErrSv2CertificateErrorUnsupportedVersion) {
		t.Fatalf("expected InvalidCertificate(UnsupportedVersion), got %v", err)
	}

	// A validity window that ends before it starts holds no time at all.
	empty, err := sv2.Sv2CertificateSign(authorityPrivateKey(), staticPubKey, now+60, now-60)
	if err != nil {
		t.Fatalf("Sv2CertificateSign(empty window) failed: %v", err)
	}
	if err := sv2.Sv2CertificateCheckValidityWindow(empty, now); !errors.Is(err, sv2.ErrSv2CertificateErrorEmptyValidityWindow) {
		t.Fatalf("expected EmptyValidityWindow, got %v", err)
	}

	// The initiator names these reasons too.
	notYet, err := sv2.Sv2CertificateSign(authorityPrivateKey(), staticPubKey, now+3600, now+7200)
	if err != nil {
		t.Fatalf("Sv2CertificateSign(not yet valid) failed: %v", err)
	}
	_, err = handshakeWithCertificate(t, authorityPubKey, staticPrivKey, empty)
	refused = nil
	if !errors.As(err, &refused) || !errors.Is(refused.Error_, sv2.ErrSv2CertificateErrorEmptyValidityWindow) {
		t.Fatalf("expected InvalidCertificate(EmptyValidityWindow), got %v", err)
	}
	_, err = handshakeWithCertificate(t, authorityPubKey, staticPrivKey, notYet)
	refused = nil
	if !errors.As(err, &refused) || !errors.Is(refused.Error_, sv2.ErrSv2CertificateErrorNotYetValid) {
		t.Fatalf("expected InvalidCertificate(NotYetValid), got %v", err)
	}

	// Arguments that cannot be read.
	if _, err := sv2.Sv2CodecStateNewResponder(staticPrivKey, certificate[:73]); !errors.Is(err, sv2.ErrSv2CodecErrorBadCertificate) {
		t.Fatalf("expected BadCertificate for a short certificate, got %v", err)
	}
	if _, err := sv2.Sv2CertificateSign([]byte("short"), staticPubKey, now, now+1); !errors.Is(err, sv2.ErrSv2CertificateErrorBadKey) {
		t.Fatalf("expected BadKey for a short authority key, got %v", err)
	}
}
