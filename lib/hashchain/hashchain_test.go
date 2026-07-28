package hashchain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"
)

func newTestKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	return k
}

func sampleReceipt(seq uint64, prev string) Receipt {
	return Receipt{
		OperationType:     OperationKASRewrap,
		TDFPolicyHash:     HashBase64URL([]byte("policy-body")),
		EntityID:          "user@example.com",
		Decision:          DecisionPermit,
		Timestamp:         "2026-07-20T00:00:00Z",
		LogSequenceNumber: seq,
		PrevEntryHash:     prev,
		KASKeyID:          "kid-123",
		KASURL:            "https://kas.example.com",
	}
}

func TestSignVerifyRoundTrip(t *testing.T) {
	key := newTestKey(t)
	r := sampleReceipt(0, "")
	rj, err := MarshalReceipt(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	sig, err := SignReceipt(key, rj)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if err := VerifySignature(&key.PublicKey, rj, sig); err != nil {
		t.Fatalf("verify: %v", err)
	}
}

func TestVerifyDetectsTamper(t *testing.T) {
	key := newTestKey(t)
	r := sampleReceipt(0, "")
	rj, _ := MarshalReceipt(r)
	sig, _ := SignReceipt(key, rj)

	// Tamper with the receipt bytes after signing.
	tampered := sampleReceipt(0, "")
	tampered.Decision = DecisionDeny
	tj, _ := MarshalReceipt(tampered)

	err := VerifySignature(&key.PublicKey, tj, sig)
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}
}

func TestVerifyWrongKey(t *testing.T) {
	key := newTestKey(t)
	other := newTestKey(t)
	r := sampleReceipt(0, "")
	rj, _ := MarshalReceipt(r)
	sig, _ := SignReceipt(key, rj)
	if err := VerifySignature(&other.PublicKey, rj, sig); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid with wrong key, got %v", err)
	}
}

func TestVerifyBadSignatureEncoding(t *testing.T) {
	key := newTestKey(t)
	rj, _ := MarshalReceipt(sampleReceipt(0, ""))
	err := VerifySignature(&key.PublicKey, rj, "not*base64url")
	if err == nil || errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected decode error distinct from ErrSignatureInvalid, got %v", err)
	}
}

func buildChain(t *testing.T, n int) []Receipt {
	t.Helper()
	chain := make([]Receipt, 0, n)
	prev := ""
	for i := range n {
		r := sampleReceipt(uint64(i), prev)
		chain = append(chain, r)
		rj, _ := MarshalReceipt(r)
		prev = ComputeReceiptHash(rj)
	}
	return chain
}

func TestChainContinuityValid(t *testing.T) {
	if err := VerifyChainContinuity(buildChain(t, 5)); err != nil {
		t.Fatalf("expected valid chain, got %v", err)
	}
	if err := VerifyChainContinuity(nil); err != nil {
		t.Fatalf("empty chain should be valid, got %v", err)
	}
}

func TestChainContinuityDetectsGap(t *testing.T) {
	chain := buildChain(t, 3)
	chain[2].LogSequenceNumber = 99 // break sequence
	if err := VerifyChainContinuity(chain); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken for sequence gap, got %v", err)
	}
}

func TestChainContinuityDetectsPrevHashMismatch(t *testing.T) {
	chain := buildChain(t, 3)
	chain[1].PrevEntryHash = "tampered"
	if err := VerifyChainContinuity(chain); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken for prev-hash mismatch, got %v", err)
	}
}

func TestChainContinuityFirstEntryPrevMustBeEmpty(t *testing.T) {
	chain := buildChain(t, 2)
	chain[0].PrevEntryHash = "nonempty"
	if err := VerifyChainContinuity(chain); !errors.Is(err, ErrChainBroken) {
		t.Fatalf("expected ErrChainBroken when first prev not empty, got %v", err)
	}
}

func TestKeyThumbprintStable(t *testing.T) {
	key := newTestKey(t)
	a, err := KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	b, _ := KeyThumbprint(&key.PublicKey)
	if a != b {
		t.Fatalf("thumbprint not stable: %q != %q", a, b)
	}
	other := newTestKey(t)
	c, _ := KeyThumbprint(&other.PublicKey)
	if a == c {
		t.Fatalf("distinct keys produced identical thumbprints")
	}
}
