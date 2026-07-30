package trust

// End-to-end attestation test: the KAS-side producer (LoggingKeyManager +
// hashchain) emits a receipt envelope that the OpenTDF Go SDK verifier accepts.
// This crosses the real producer/consumer boundary
// (CONTRACT:C1-LOGGING-KEY-MANAGER -> D1-KAS-RECEIPT -> I1-VERIFY-KAS-RECEIPT),
// including the typed proto field that carries the envelope on the wire.

import (
	"errors"
	"testing"

	"github.com/opentdf/platform/lib/hashchain"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
)

const e2ePolicyBody = "eyJib2R5Ijp7ImRhdGFBdHRyaWJ1dGVzIjpbXX19"

// onTheWire places a produced envelope where the rewrap handler places it, so
// the verifier reads it exactly as it would from a live KAS response.
func onTheWire(env ReceiptEnvelope) *kaspb.KeyAccessRewrapResult {
	return &kaspb.KeyAccessRewrapResult{
		ReceiptEnvelope: &kaspb.KASReceiptEnvelope{
			Receipt:   env.Receipt,
			Signature: env.Signature,
		},
	}
}

// issue produces a receipt over e2ePolicyBody. Every case here binds the same
// policy body; what varies is the key, the kid, and the decision.
func issue(t *testing.T, m *LoggingKeyManager, entityID, decision string) *kaspb.KeyAccessRewrapResult {
	t.Helper()
	env, err := m.AppendReceiptEnvelope(hashchain.OperationKASRewrap,
		hashchain.HashBase64URL([]byte(e2ePolicyBody)), entityID, decision)
	if err != nil {
		t.Fatalf("append: %v", err)
	}
	return onTheWire(env)
}

func TestReceiptEndToEndHappyPath(t *testing.T) {
	signer, key := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)

	result := issue(t, m, "user@example.com", hashchain.DecisionPermit)

	receipt, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected valid receipt, got %v", err)
	}
	if receipt.Decision != hashchain.DecisionPermit || receipt.KASKeyID != signer.KeyID() {
		t.Fatalf("unexpected receipt fields: %+v", receipt)
	}
	// Self-containment: the receipt alone tells a holder which service issued it
	// and which platform publishes the key that verifies it.
	if receipt.KASURL != testKASURL {
		t.Errorf("expected kas_url %q, got %q", testKASURL, receipt.KASURL)
	}
	if receipt.PlatformEndpoint != testPlatformEndpoint {
		t.Errorf("expected platform_endpoint %q, got %q", testPlatformEndpoint, receipt.PlatformEndpoint)
	}
}

func TestReceiptEndToEndPolicyMismatch(t *testing.T) {
	signer, key := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)

	result := issue(t, m, "user", hashchain.DecisionPermit)

	_, err := otdf.VerifyRewrapReceipt(result, "a-different-policy-body", &key.PublicKey)
	if !errors.Is(err, otdf.ErrReceiptPolicyMismatch) {
		t.Fatalf("expected ErrReceiptPolicyMismatch, got %v", err)
	}
}

func TestReceiptEndToEndWrongKeyIsTamper(t *testing.T) {
	signer, _ := newTestSigner(t)
	_, other := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)

	result := issue(t, m, "user", hashchain.DecisionPermit)

	if _, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &other.PublicKey); !errors.Is(err, otdf.ErrReceiptSignatureInvalid) {
		t.Fatalf("expected ErrReceiptSignatureInvalid with wrong key, got %v", err)
	}
}

// A receipt whose kas_key_id disagrees with the key that signed it is rejected
// (ErrKeyIDMismatch). That state is unreachable through this producer by
// construction: hashchain.NewSigner derives the kid from the signing key, so a
// LoggingKeyManager cannot be built to misdeclare one. Assert the invariant
// here; the rejection path itself is covered against hand-forged receipts in
// lib/hashchain (TestVerifyReceiptKeyIDMismatch) and in the SDK.
func TestReceiptEndToEndKeyIDIsAlwaysTheSigningKey(t *testing.T) {
	signer, key := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)

	result := issue(t, m, "user", hashchain.DecisionPermit)

	receipt, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected valid receipt, got %v", err)
	}
	want, err := hashchain.KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	if receipt.KASKeyID != want {
		t.Fatalf("expected kas_key_id %q, got %q", want, receipt.KASKeyID)
	}
}

func TestReceiptEndToEndDenyIsAttested(t *testing.T) {
	signer, key := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)

	result := issue(t, m, "user", hashchain.DecisionDeny)

	receipt, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("deny receipt should verify: %v", err)
	}
	if receipt.Decision != hashchain.DecisionDeny {
		t.Fatalf("expected DENY, got %q", receipt.Decision)
	}
}
