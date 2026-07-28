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

	"github.com/opentdf/platform/protocol/go/kas"
	"google.golang.org/protobuf/types/known/structpb"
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

// mkEnvelope builds an X-KAS-Receipt metadata value the same way the KAS server
// does (mirrors trust.LoggingKeyManager.AppendReceipt).
func mkEnvelope(t *testing.T, key *ecdsa.PrivateKey, r KASReceipt) string {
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
	env := receiptEnvelope{
		Receipt:   base64.RawURLEncoding.EncodeToString(receiptJSON),
		Signature: base64.RawURLEncoding.EncodeToString(sig),
	}
	envJSON, _ := json.Marshal(env)
	return base64.StdEncoding.EncodeToString(envJSON)
}

func validReceipt() KASReceipt {
	kidSum := sha256.Sum256([]byte("kid"))
	policySum := sha256.Sum256([]byte(testPolicyBody))
	return KASReceipt{
		OperationType:     "KAS_REWRAP",
		TDFPolicyHash:     base64.RawURLEncoding.EncodeToString(policySum[:]),
		EntityID:          "user@example.com",
		Decision:          "PERMIT",
		Timestamp:         "2026-07-20T00:00:00Z",
		LogSequenceNumber: 7,
		PrevEntryHash:     "",
		KASKeyID:          base64.RawURLEncoding.EncodeToString(kidSum[:]),
		KASURL:            "https://kas.example.com",
	}
}

func TestVerifyKASReceiptHappyPath(t *testing.T) {
	key := mkKey(t)
	env := mkEnvelope(t, key, validReceipt())

	got, err := VerifyKASReceipt(env, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if got == nil || got.Decision != "PERMIT" || got.LogSequenceNumber != 7 {
		t.Fatalf("unexpected receipt: %+v", got)
	}
	if got.KASURL != "https://kas.example.com" {
		t.Fatalf("expected kas_url to round-trip, got %q", got.KASURL)
	}
}

func TestVerifyKASReceiptTamperDetected(t *testing.T) {
	key := mkKey(t)
	r := validReceipt()
	env := mkEnvelope(t, key, r)

	// Decode, flip a field, re-encode WITHOUT re-signing → signature must fail.
	raw, _ := base64.StdEncoding.DecodeString(env)
	var e receiptEnvelope
	_ = json.Unmarshal(raw, &e)
	receiptJSON, _ := base64.RawURLEncoding.DecodeString(e.Receipt)
	var tampered KASReceipt
	_ = json.Unmarshal(receiptJSON, &tampered)
	tampered.Decision = "DENY" // tamper
	tj, _ := json.Marshal(tampered)
	e.Receipt = base64.RawURLEncoding.EncodeToString(tj)
	ej, _ := json.Marshal(e)
	tamperedEnv := base64.StdEncoding.EncodeToString(ej)

	_, err := VerifyKASReceipt(tamperedEnv, testPolicyBody, &key.PublicKey)
	if !errors.Is(err, ErrReceiptSignatureInvalid) {
		t.Fatalf("expected ErrReceiptSignatureInvalid, got %v", err)
	}
}

func TestVerifyKASReceiptWrongKey(t *testing.T) {
	key := mkKey(t)
	other := mkKey(t)
	env := mkEnvelope(t, key, validReceipt())
	if _, err := VerifyKASReceipt(env, testPolicyBody, &other.PublicKey); !errors.Is(err, ErrReceiptSignatureInvalid) {
		t.Fatalf("expected ErrReceiptSignatureInvalid with wrong key, got %v", err)
	}
}

func TestVerifyKASReceiptPolicyMismatch(t *testing.T) {
	key := mkKey(t)
	env := mkEnvelope(t, key, validReceipt())

	_, err := VerifyKASReceipt(env, "a-different-policy-body", &key.PublicKey)
	if !errors.Is(err, ErrReceiptPolicyMismatch) {
		t.Fatalf("expected ErrReceiptPolicyMismatch, got %v", err)
	}
}

// A tampered receipt sent with the wrong policy must report tamper, not policy
// mismatch — signature is verified first.
func TestVerifyKASReceiptSignatureCheckedBeforePolicy(t *testing.T) {
	key := mkKey(t)
	// Tamper the signature AND pass a non-matching policy body. Both checks would
	// fail; the signature must be reported (it is verified first).
	env := mkEnvelope(t, key, validReceipt())
	raw, _ := base64.StdEncoding.DecodeString(env)
	var e receiptEnvelope
	_ = json.Unmarshal(raw, &e)
	e.Signature = base64.RawURLEncoding.EncodeToString([]byte("garbage-signature-bytes-000000"))
	ej, _ := json.Marshal(e)
	badEnv := base64.StdEncoding.EncodeToString(ej)

	_, err := VerifyKASReceipt(badEnv, "totally-different-policy", &key.PublicKey)
	if !errors.Is(err, ErrReceiptSignatureInvalid) {
		t.Fatalf("expected signature error (checked before policy), got %v", err)
	}
}

func TestVerifyKASReceiptMalformed(t *testing.T) {
	key := mkKey(t)
	cases := map[string]string{
		"not base64":    "!!!not-base64!!!",
		"not json":      base64.StdEncoding.EncodeToString([]byte("not json")),
		"bad inner b64": base64.StdEncoding.EncodeToString([]byte(`{"receipt":"!!!","signature":"!!!"}`)),
		"empty":         "",
	}
	for name, val := range cases {
		t.Run(name, func(t *testing.T) {
			_, err := VerifyKASReceipt(val, testPolicyBody, &key.PublicKey)
			if !errors.Is(err, ErrReceiptMalformed) {
				t.Fatalf("expected ErrReceiptMalformed, got %v", err)
			}
		})
	}
}

func TestVerifyKASReceiptNilKey(t *testing.T) {
	if _, err := VerifyKASReceipt("x", "y", nil); !errors.Is(err, ErrReceiptMalformed) {
		t.Fatalf("expected ErrReceiptMalformed for nil key, got %v", err)
	}
}

// mkEnvelopeParts returns the base64url receipt + signature pair carried by the
// typed KASReceiptEnvelope proto field (the same inner values mkEnvelope wraps
// into the legacy metadata string).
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

func TestVerifyRewrapReceiptTypedField(t *testing.T) {
	key := mkKey(t)
	rc, sig := mkEnvelopeParts(t, key, validReceipt())
	result := &kas.KeyAccessRewrapResult{
		ReceiptEnvelope: &kas.KASReceiptEnvelope{Receipt: rc, Signature: sig},
	}

	got, err := VerifyRewrapReceipt(result, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if got == nil || got.Decision != "PERMIT" || got.LogSequenceNumber != 7 {
		t.Fatalf("unexpected receipt: %+v", got)
	}
}

func TestVerifyRewrapReceiptMetadataFallback(t *testing.T) {
	key := mkKey(t)
	env := mkEnvelope(t, key, validReceipt())
	result := &kas.KeyAccessRewrapResult{
		Metadata: map[string]*structpb.Value{
			KASReceiptMetadataKey: structpb.NewStringValue(env),
		},
	}

	got, err := VerifyRewrapReceipt(result, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected nil error, got %v", err)
	}
	if got == nil || got.Decision != "PERMIT" {
		t.Fatalf("unexpected receipt from metadata fallback: %+v", got)
	}
}

// When both carriers are present the typed field wins: a valid typed field
// verifies even though the metadata entry is garbage.
func TestVerifyRewrapReceiptPrefersTypedField(t *testing.T) {
	key := mkKey(t)
	rc, sig := mkEnvelopeParts(t, key, validReceipt())
	result := &kas.KeyAccessRewrapResult{
		ReceiptEnvelope: &kas.KASReceiptEnvelope{Receipt: rc, Signature: sig},
		Metadata: map[string]*structpb.Value{
			KASReceiptMetadataKey: structpb.NewStringValue("garbage-not-a-valid-envelope"),
		},
	}

	if _, err := VerifyRewrapReceipt(result, testPolicyBody, &key.PublicKey); err != nil {
		t.Fatalf("expected typed field to be preferred and verify, got %v", err)
	}
}

func TestVerifyRewrapReceiptMissing(t *testing.T) {
	key := mkKey(t)
	if _, err := VerifyRewrapReceipt(&kas.KeyAccessRewrapResult{}, testPolicyBody, &key.PublicKey); !errors.Is(err, ErrReceiptMissing) {
		t.Fatalf("expected ErrReceiptMissing for empty result, got %v", err)
	}
	if _, err := VerifyRewrapReceipt(nil, testPolicyBody, &key.PublicKey); !errors.Is(err, ErrReceiptMissing) {
		t.Fatalf("expected ErrReceiptMissing for nil result, got %v", err)
	}
}
