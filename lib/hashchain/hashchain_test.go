package hashchain

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"encoding/base64"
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

const testPolicyBody = "policy-body"

// signedReceipt builds the two envelope fields VerifyReceipt consumes:
// base64url(canonical receipt JSON) and its base64url(DER) signature. The
// receipt's kas_key_id is set to the signing key's real thumbprint, which is
// what a genuine issuer does.
func signedReceipt(t *testing.T, key *ecdsa.PrivateKey, mutate func(*Receipt)) (string, string) {
	t.Helper()
	kid, err := KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	r := sampleReceipt(0, "")
	r.KASKeyID = kid
	if mutate != nil {
		mutate(&r)
	}
	rj, err := MarshalReceipt(r)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	sig, err := SignReceipt(key, rj)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(rj), sig
}

func TestVerifyReceiptHappyPath(t *testing.T) {
	key := newTestKey(t)
	receiptB64, sig := signedReceipt(t, key, nil)

	got, err := VerifyReceipt(receiptB64, sig, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.Decision != DecisionPermit {
		t.Errorf("decision = %q, want %q", got.Decision, DecisionPermit)
	}
	if got.EntityID != "user@example.com" {
		t.Errorf("entity_id = %q", got.EntityID)
	}
}

func TestVerifyReceiptTamperDetected(t *testing.T) {
	key := newTestKey(t)
	_, sig := signedReceipt(t, key, nil)

	// Swap in a different receipt body while keeping the original signature.
	tampered := sampleReceipt(0, "")
	tampered.Decision = DecisionDeny
	tj, _ := MarshalReceipt(tampered)

	_, err := VerifyReceipt(base64.RawURLEncoding.EncodeToString(tj), sig, testPolicyBody, &key.PublicKey)
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}
}

func TestVerifyReceiptWrongKey(t *testing.T) {
	key := newTestKey(t)
	other := newTestKey(t)
	receiptB64, sig := signedReceipt(t, key, nil)

	if _, err := VerifyReceipt(receiptB64, sig, testPolicyBody, &other.PublicKey); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}
}

func TestVerifyReceiptPolicyMismatch(t *testing.T) {
	key := newTestKey(t)
	receiptB64, sig := signedReceipt(t, key, nil)

	got, err := VerifyReceipt(receiptB64, sig, "a-different-policy", &key.PublicKey)
	if !errors.Is(err, ErrPolicyMismatch) {
		t.Fatalf("expected ErrPolicyMismatch, got %v", err)
	}
	// The parsed receipt comes back so callers can report what was claimed.
	if got == nil {
		t.Fatal("expected the parsed receipt alongside the policy mismatch")
	}
}

// A tampered receipt must report the signature failure, not a downstream
// mismatch — otherwise the error tells an attacker which field to fix next.
func TestVerifyReceiptSignatureCheckedBeforeBindings(t *testing.T) {
	key := newTestKey(t)
	_, sig := signedReceipt(t, key, nil)

	// This body differs in policy hash AND kid, but it is also unsigned.
	other := sampleReceipt(0, "")
	other.TDFPolicyHash = HashBase64URL([]byte("other-policy"))
	other.KASKeyID = "not-the-thumbprint"
	oj, _ := MarshalReceipt(other)

	_, err := VerifyReceipt(base64.RawURLEncoding.EncodeToString(oj), sig, "other-policy", &key.PublicKey)
	if !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid to take precedence, got %v", err)
	}
}

// An authentic receipt that misdeclares which key signed it is a real integrity
// signal, so it must not verify clean.
func TestVerifyReceiptKeyIDMismatch(t *testing.T) {
	key := newTestKey(t)
	receiptB64, sig := signedReceipt(t, key, func(r *Receipt) {
		r.KASKeyID = "kid-that-does-not-match"
	})

	_, err := VerifyReceipt(receiptB64, sig, testPolicyBody, &key.PublicKey)
	if !errors.Is(err, ErrKeyIDMismatch) {
		t.Fatalf("expected ErrKeyIDMismatch, got %v", err)
	}
}

func TestVerifyReceiptMalformed(t *testing.T) {
	key := newTestKey(t)
	validB64, validSig := signedReceipt(t, key, nil)

	// Authentically signed, but the payload is not a receipt. Only a correctly
	// signed body reaches the unmarshal step, since the signature is checked
	// first.
	notJSON := []byte("plain text")
	notJSONSig, err := SignReceipt(key, notJSON)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	tests := []struct {
		name    string
		receipt string
		sig     string
	}{
		{"receipt not base64url", "not*base64url", validSig},
		{"signature not base64url", validB64, "not*base64url"},
		{"signed payload not json", base64.RawURLEncoding.EncodeToString(notJSON), notJSONSig},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := VerifyReceipt(tc.receipt, tc.sig, testPolicyBody, &key.PublicKey); !errors.Is(err, ErrMalformed) {
				t.Fatalf("expected ErrMalformed, got %v", err)
			}
		})
	}
}

func TestVerifyReceiptNilKey(t *testing.T) {
	key := newTestKey(t)
	receiptB64, sig := signedReceipt(t, key, nil)

	if _, err := VerifyReceipt(receiptB64, sig, testPolicyBody, nil); !errors.Is(err, ErrMalformed) {
		t.Fatalf("expected ErrMalformed for nil key, got %v", err)
	}
}

// PlatformEndpoint must survive the sign/verify round trip: it is the field a
// verifier uses to locate the well-known document that publishes the key.
func TestVerifyReceiptCarriesPlatformEndpoint(t *testing.T) {
	key := newTestKey(t)
	receiptB64, sig := signedReceipt(t, key, func(r *Receipt) {
		r.PlatformEndpoint = "https://platform.example.com"
	})

	got, err := VerifyReceipt(receiptB64, sig, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if got.PlatformEndpoint != "https://platform.example.com" {
		t.Errorf("platform_endpoint = %q, want https://platform.example.com", got.PlatformEndpoint)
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
