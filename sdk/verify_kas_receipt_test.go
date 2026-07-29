package sdk

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"

	"github.com/opentdf/platform/lib/hashchain"
	"github.com/opentdf/platform/protocol/go/kas"
)

const testPolicyBody = "eyJib2R5Ijp7ImRhdGFBdHRyaWJ1dGVzIjpbXX19" // arbitrary base64 policy body

func mkKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	return k
}

// validReceipt builds a receipt whose kas_key_id is the real thumbprint of key,
// as a genuine KAS issues it. Verification rejects a receipt that misdeclares
// its signing key, so fixtures cannot use a placeholder kid.
func validReceipt(t *testing.T, key *ecdsa.PrivateKey) KASReceipt {
	t.Helper()
	kid, err := hashchain.KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	policySum := sha256.Sum256([]byte(testPolicyBody))
	return KASReceipt{
		OperationType:     "KAS_REWRAP",
		TDFPolicyHash:     base64.RawURLEncoding.EncodeToString(policySum[:]),
		EntityID:          "user@example.com",
		Decision:          "PERMIT",
		Timestamp:         "2026-07-20T00:00:00Z",
		LogSequenceNumber: 7,
		PrevEntryHash:     "",
		KASKeyID:          kid,
		KASURL:            "https://kas.example.com",
		PlatformEndpoint:  "https://platform.example.com",
	}
}

// mkEnvelopeParts returns the base64url receipt + signature pair carried by the
// typed KASReceiptEnvelope proto field.
func mkEnvelopeParts(t *testing.T, key *ecdsa.PrivateKey, r KASReceipt) (string, string) {
	t.Helper()
	receiptJSON, err := json.Marshal(r)
	if err != nil {
		t.Fatalf("marshal receipt: %v", err)
	}
	digest := sha256.Sum256(receiptJSON)
	sig, err := ecdsa.SignASN1(rand.Reader, key, digest[:])
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	return base64.RawURLEncoding.EncodeToString(receiptJSON), base64.RawURLEncoding.EncodeToString(sig)
}

func typedResult(t *testing.T, key *ecdsa.PrivateKey, r KASReceipt) *kas.KeyAccessRewrapResult {
	t.Helper()
	rc, sig := mkEnvelopeParts(t, key, r)
	return &kas.KeyAccessRewrapResult{
		ReceiptEnvelope: &kas.KASReceiptEnvelope{Receipt: rc, Signature: sig},
	}
}

func TestVerifyRewrapReceiptTypedField(t *testing.T) {
	key := mkKey(t)
	got, err := VerifyRewrapReceipt(typedResult(t, key, validReceipt(t, key)), testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if got == nil || got.Decision != "PERMIT" || got.LogSequenceNumber != 7 {
		t.Fatalf("unexpected receipt: %+v", got)
	}
}

// Both self-locating fields must survive the wire round trip: a holder needs
// platform_endpoint to find the well-known document and kas_url to identify the
// issuing service.
func TestVerifyRewrapReceiptCarriesEndpoints(t *testing.T) {
	key := mkKey(t)
	got, err := VerifyRewrapReceipt(typedResult(t, key, validReceipt(t, key)), testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if got.KASURL != "https://kas.example.com" {
		t.Errorf("kas_url = %q", got.KASURL)
	}
	if got.PlatformEndpoint != "https://platform.example.com" {
		t.Errorf("platform_endpoint = %q", got.PlatformEndpoint)
	}
}

func TestVerifyRewrapReceiptMissing(t *testing.T) {
	key := mkKey(t)
	cases := map[string]*kas.KeyAccessRewrapResult{
		"nil result":    nil,
		"empty result":  {},
		"nil envelope":  {ReceiptEnvelope: nil},
		"empty receipt": {ReceiptEnvelope: &kas.KASReceiptEnvelope{Receipt: ""}},
	}
	for name, result := range cases {
		t.Run(name, func(t *testing.T) {
			if _, err := VerifyRewrapReceipt(result, testPolicyBody, &key.PublicKey); !errors.Is(err, ErrReceiptMissing) {
				t.Fatalf("expected ErrReceiptMissing, got %v", err)
			}
		})
	}
}

// Verification itself lives in lib/hashchain and is tested there. What matters
// here is that the SDK's exported sentinels alias hashchain's, so callers can
// match failures with errors.Is against either package.
func TestVerifyRewrapReceiptErrorsAreMatchable(t *testing.T) {
	key := mkKey(t)
	other := mkKey(t)

	t.Run("signature invalid", func(t *testing.T) {
		result := typedResult(t, key, validReceipt(t, key))
		_, err := VerifyRewrapReceipt(result, testPolicyBody, &other.PublicKey)
		if !errors.Is(err, ErrReceiptSignatureInvalid) || !errors.Is(err, hashchain.ErrSignatureInvalid) {
			t.Fatalf("expected ErrReceiptSignatureInvalid, got %v", err)
		}
	})

	t.Run("policy mismatch", func(t *testing.T) {
		result := typedResult(t, key, validReceipt(t, key))
		_, err := VerifyRewrapReceipt(result, "a-different-policy-body", &key.PublicKey)
		if !errors.Is(err, ErrReceiptPolicyMismatch) || !errors.Is(err, hashchain.ErrPolicyMismatch) {
			t.Fatalf("expected ErrReceiptPolicyMismatch, got %v", err)
		}
	})

	t.Run("key id mismatch", func(t *testing.T) {
		r := validReceipt(t, key)
		r.KASKeyID = "not-the-signing-key-thumbprint"
		_, err := VerifyRewrapReceipt(typedResult(t, key, r), testPolicyBody, &key.PublicKey)
		if !errors.Is(err, ErrReceiptKeyIDMismatch) || !errors.Is(err, hashchain.ErrKeyIDMismatch) {
			t.Fatalf("expected ErrReceiptKeyIDMismatch, got %v", err)
		}
	})

	t.Run("malformed", func(t *testing.T) {
		result := &kas.KeyAccessRewrapResult{
			ReceiptEnvelope: &kas.KASReceiptEnvelope{Receipt: "!!!not-base64url!!!", Signature: "!!!"},
		}
		_, err := VerifyRewrapReceipt(result, testPolicyBody, &key.PublicKey)
		if !errors.Is(err, ErrReceiptMalformed) || !errors.Is(err, hashchain.ErrMalformed) {
			t.Fatalf("expected ErrReceiptMalformed, got %v", err)
		}
	})

	t.Run("nil key", func(t *testing.T) {
		result := typedResult(t, key, validReceipt(t, key))
		if _, err := VerifyRewrapReceipt(result, testPolicyBody, nil); !errors.Is(err, ErrReceiptMalformed) {
			t.Fatalf("expected ErrReceiptMalformed for nil key, got %v", err)
		}
	})
}
