package trust

// End-to-end attestation test: the KAS-side producer (LoggingKeyManager +
// hashchain) emits a receipt envelope that the OpenTDF Go SDK verifier accepts.
// This crosses the real producer/consumer boundary
// (CONTRACT:C1-LOGGING-KEY-MANAGER -> D1-KAS-RECEIPT -> I1-VERIFY-KAS-RECEIPT).

import (
	"errors"
	"testing"

	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/internal/hashchain"
)

const e2ePolicyBody = "eyJib2R5Ijp7ImRhdGFBdHRyaWJ1dGVzIjpbXX19"

func TestReceiptEndToEndHappyPath(t *testing.T) {
	key, kid := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, nil)

	policyHash := hashchain.HashBase64URL([]byte(e2ePolicyBody))
	env, err := m.AppendReceipt(hashchain.OperationKASRewrap, policyHash, "user@example.com", hashchain.DecisionPermit)
	if err != nil {
		t.Fatalf("append: %v", err)
	}

	receipt, err := otdf.VerifyKASReceipt(env, e2ePolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("expected valid receipt, got %v", err)
	}
	if receipt.Decision != hashchain.DecisionPermit || receipt.KASKeyID != kid {
		t.Fatalf("unexpected receipt fields: %+v", receipt)
	}
	if receipt.KASURL != testKASURL {
		t.Fatalf("expected self-contained kas_url %q, got %q", testKASURL, receipt.KASURL)
	}
}

func TestReceiptEndToEndPolicyMismatch(t *testing.T) {
	key, kid := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, nil)

	policyHash := hashchain.HashBase64URL([]byte(e2ePolicyBody))
	env, _ := m.AppendReceipt(hashchain.OperationKASRewrap, policyHash, "user", hashchain.DecisionPermit)

	_, err := otdf.VerifyKASReceipt(env, "a-different-policy-body", &key.PublicKey)
	if !errors.Is(err, otdf.ErrReceiptPolicyMismatch) {
		t.Fatalf("expected ErrReceiptPolicyMismatch, got %v", err)
	}
}

func TestReceiptEndToEndWrongKeyIsTamper(t *testing.T) {
	key, kid := newSigner(t)
	other, _ := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, nil)

	policyHash := hashchain.HashBase64URL([]byte(e2ePolicyBody))
	env, _ := m.AppendReceipt(hashchain.OperationKASRewrap, policyHash, "user", hashchain.DecisionPermit)

	if _, err := otdf.VerifyKASReceipt(env, e2ePolicyBody, &other.PublicKey); !errors.Is(err, otdf.ErrReceiptSignatureInvalid) {
		t.Fatalf("expected ErrReceiptSignatureInvalid with wrong key, got %v", err)
	}
}

func TestReceiptEndToEndDenyIsAttested(t *testing.T) {
	key, kid := newSigner(t)
	m := NewLoggingKeyManager(nil, key, kid, testKASURL, nil)

	policyHash := hashchain.HashBase64URL([]byte(e2ePolicyBody))
	env, _ := m.AppendReceipt(hashchain.OperationKASRewrap, policyHash, "user", hashchain.DecisionDeny)

	receipt, err := otdf.VerifyKASReceipt(env, e2ePolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("deny receipt should verify: %v", err)
	}
	if receipt.Decision != hashchain.DecisionDeny {
		t.Fatalf("expected DENY, got %q", receipt.Decision)
	}
}
