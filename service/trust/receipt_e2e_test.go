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
	key, kid := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, testPlatformEndpoint, nil)

	result := issue(t, m, "user@example.com", hashchain.DecisionPermit)

	receipt, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected valid receipt, got %v", err)
	}
	if receipt.Decision != hashchain.DecisionPermit || receipt.KASKeyID != kid {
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
	key, kid := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, testPlatformEndpoint, nil)

	result := issue(t, m, "user", hashchain.DecisionPermit)

	_, err := otdf.VerifyRewrapReceipt(result, "a-different-policy-body", &key.PublicKey)
	if !errors.Is(err, otdf.ErrReceiptPolicyMismatch) {
		t.Fatalf("expected ErrReceiptPolicyMismatch, got %v", err)
	}
}

func TestReceiptEndToEndWrongKeyIsTamper(t *testing.T) {
	key, kid := newSigner(t)
	other, _ := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, testPlatformEndpoint, nil)

	result := issue(t, m, "user", hashchain.DecisionPermit)

	if _, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &other.PublicKey); !errors.Is(err, otdf.ErrReceiptSignatureInvalid) {
		t.Fatalf("expected ErrReceiptSignatureInvalid with wrong key, got %v", err)
	}
}

// A KAS that signs with one key but labels the receipt with another kid is
// rejected even though the signature itself is valid — the kid a real KAS emits
// is the thumbprint of its own signing key.
func TestReceiptEndToEndKeyIDMismatch(t *testing.T) {
	key, _ := newSigner(t)
	_, otherKID := newSigner(t)
	m := NewLoggingKeyManager(nil, key, otherKID, testKASURL, testPlatformEndpoint, nil)

	result := issue(t, m, "user", hashchain.DecisionPermit)

	if _, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &key.PublicKey); !errors.Is(err, otdf.ErrReceiptKeyIDMismatch) {
		t.Fatalf("expected ErrReceiptKeyIDMismatch, got %v", err)
	}
}

func TestReceiptEndToEndDenyIsAttested(t *testing.T) {
	key, kid := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, testPlatformEndpoint, nil)

	result := issue(t, m, "user", hashchain.DecisionDeny)

	receipt, err := otdf.VerifyRewrapReceipt(result, e2ePolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("deny receipt should verify: %v", err)
	}
	if receipt.Decision != hashchain.DecisionDeny {
		t.Fatalf("expected DENY, got %q", receipt.Decision)
	}
}
