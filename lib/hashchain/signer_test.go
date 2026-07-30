package hashchain

import (
	"crypto/ecdsa"
	"errors"
	"sync"
	"testing"
)

const (
	testKASURL           = "https://kas.example.com/kas"
	testPlatformEndpoint = "https://platform.example.com"
)

func newTestSigner(t *testing.T) (*Signer, *ecdsa.PrivateKey) {
	t.Helper()
	key := newTestKey(t)
	s, err := NewSigner(key, testKASURL, testPlatformEndpoint)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return s, key
}

// The headline property: what Sign produces, VerifyEnvelope accepts, with no
// transport, no SDK, and no rewrap in between.
func TestSignerRoundTrip(t *testing.T) {
	s, key := newTestSigner(t)

	env, signed, err := s.SignPolicyBody(OperationKASRewrap, []byte(testPolicyBody), "maya@example.com", DecisionPermit)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	got, err := VerifyEnvelope(env, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if *got != signed {
		t.Fatalf("verified receipt %+v != signed receipt %+v", *got, signed)
	}
	if got.Decision != DecisionPermit || got.EntityID != "maya@example.com" {
		t.Fatalf("unexpected receipt fields: %+v", got)
	}
	if got.KASURL != testKASURL || got.PlatformEndpoint != testPlatformEndpoint {
		t.Fatalf("issuer fields not stamped: %+v", got)
	}
}

// A Signer cannot misdeclare its own key: kas_key_id is derived, not supplied,
// so ErrKeyIDMismatch is unreachable through this producer.
func TestSignerDerivesKeyID(t *testing.T) {
	s, key := newTestSigner(t)

	want, err := KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	if s.KeyID() != want {
		t.Fatalf("KeyID() = %q, want %q", s.KeyID(), want)
	}

	_, signed, err := s.Sign(OperationKASRewrap, "h", "u", DecisionPermit)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if signed.KASKeyID != want {
		t.Fatalf("receipt kas_key_id = %q, want %q", signed.KASKeyID, want)
	}
}

func TestNewSignerNilKey(t *testing.T) {
	if _, err := NewSigner(nil, testKASURL, testPlatformEndpoint); err == nil {
		t.Fatal("expected an error for a nil signing key")
	}
}

// SignPolicyBody must be exactly Sign over the hashed body — the convenience
// must not diverge from the primitive.
func TestSignPolicyBodyMatchesHashedForm(t *testing.T) {
	s, _ := newTestSigner(t)

	_, viaBody, err := s.SignPolicyBody(OperationKASRewrap, []byte(testPolicyBody), "u", DecisionPermit)
	if err != nil {
		t.Fatalf("sign policy body: %v", err)
	}
	_, viaHash, err := s.Sign(OperationKASRewrap, HashBase64URL([]byte(testPolicyBody)), "u", DecisionPermit)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}
	if viaBody.TDFPolicyHash != viaHash.TDFPolicyHash {
		t.Fatalf("policy hash differs: %q vs %q", viaBody.TDFPolicyHash, viaHash.TDFPolicyHash)
	}
}

func TestSignerBuildsValidChain(t *testing.T) {
	s, key := newTestSigner(t)

	const n = 5
	for i := range n {
		if _, _, err := s.Sign(OperationKASRewrap, "h", "u", DecisionPermit); err != nil {
			t.Fatalf("sign %d: %v", i, err)
		}
	}

	entries := s.Entries()
	if len(entries) != n {
		t.Fatalf("expected %d entries, got %d", n, len(entries))
	}
	if entries[0].LogSequenceNumber != 0 || entries[0].PrevEntryHash != "" {
		t.Fatalf("first entry wrong: seq=%d prev=%q", entries[0].LogSequenceNumber, entries[0].PrevEntryHash)
	}
	if err := VerifyChainContinuity(entries); err != nil {
		t.Fatalf("chain continuity: %v", err)
	}

	// Continuity alone is not authenticity: each entry must also verify under the
	// signing key. Re-sign the canonical bytes to confirm the log is authentic.
	for i, e := range entries {
		j, err := MarshalReceipt(e)
		if err != nil {
			t.Fatalf("marshal %d: %v", i, err)
		}
		sig, err := SignReceipt(key, j)
		if err != nil {
			t.Fatalf("sign %d: %v", i, err)
		}
		if err := VerifySignature(&key.PublicKey, j, sig); err != nil {
			t.Fatalf("entry %d does not verify: %v", i, err)
		}
	}
}

// Entries must be a copy: mutating the result cannot corrupt the log.
func TestSignerEntriesIsDefensiveCopy(t *testing.T) {
	s, _ := newTestSigner(t)
	if _, _, err := s.Sign(OperationKASRewrap, "h", "u", DecisionPermit); err != nil {
		t.Fatalf("sign: %v", err)
	}

	entries := s.Entries()
	entries[0].Decision = "TAMPERED"

	if again := s.Entries(); again[0].Decision != DecisionPermit {
		t.Fatalf("log was mutated through Entries(): %q", again[0].Decision)
	}
}

func TestSignerConcurrent(t *testing.T) {
	s, _ := newTestSigner(t)

	const goroutines = 16
	const perG = 32
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for range goroutines {
		go func() {
			defer wg.Done()
			for range perG {
				if _, _, err := s.Sign(OperationKASRewrap, "h", "u", DecisionPermit); err != nil {
					t.Errorf("sign: %v", err)
				}
			}
		}()
	}
	wg.Wait()

	entries := s.Entries()
	if len(entries) != goroutines*perG {
		t.Fatalf("expected %d entries, got %d", goroutines*perG, len(entries))
	}
	// Sequence numbers must be unique and gap-free (0..N-1).
	seen := make(map[uint64]bool, len(entries))
	for _, e := range entries {
		if seen[e.LogSequenceNumber] {
			t.Fatalf("duplicate sequence number %d", e.LogSequenceNumber)
		}
		seen[e.LogSequenceNumber] = true
	}
	for i := range uint64(len(entries)) {
		if !seen[i] {
			t.Fatalf("missing sequence number %d", i)
		}
	}
	if err := VerifyChainContinuity(entries); err != nil {
		t.Fatalf("chain continuity under concurrency: %v", err)
	}
}

// Two Signers over the same key produce independent chains; interleaving them
// is not one log.
func TestSignersAreIndependentChains(t *testing.T) {
	key := newTestKey(t)
	a, err := NewSigner(key, testKASURL, testPlatformEndpoint)
	if err != nil {
		t.Fatalf("new signer a: %v", err)
	}
	b, err := NewSigner(key, testKASURL, testPlatformEndpoint)
	if err != nil {
		t.Fatalf("new signer b: %v", err)
	}

	if _, _, err := a.Sign(OperationKASRewrap, "h", "u", DecisionPermit); err != nil {
		t.Fatalf("sign a: %v", err)
	}
	_, second, err := b.Sign(OperationKASRewrap, "h", "u", DecisionPermit)
	if err != nil {
		t.Fatalf("sign b: %v", err)
	}
	if second.LogSequenceNumber != 0 || second.PrevEntryHash != "" {
		t.Fatalf("second signer should start its own chain, got seq=%d prev=%q",
			second.LogSequenceNumber, second.PrevEntryHash)
	}
}

// VerifyEnvelope must be exactly VerifyReceipt over the envelope's two fields,
// including the error taxonomy.
func TestVerifyEnvelopePolicyMismatch(t *testing.T) {
	s, key := newTestSigner(t)

	env, _, err := s.SignPolicyBody(OperationKASRewrap, []byte(testPolicyBody), "u", DecisionPermit)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	if _, err := VerifyEnvelope(env, "a-different-policy-body", &key.PublicKey); !errors.Is(err, ErrPolicyMismatch) {
		t.Fatalf("expected ErrPolicyMismatch, got %v", err)
	}
}

func TestVerifyEnvelopeWrongKey(t *testing.T) {
	s, _ := newTestSigner(t)
	other := newTestKey(t)

	env, _, err := s.SignPolicyBody(OperationKASRewrap, []byte(testPolicyBody), "u", DecisionPermit)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	if _, err := VerifyEnvelope(env, testPolicyBody, &other.PublicKey); !errors.Is(err, ErrSignatureInvalid) {
		t.Fatalf("expected ErrSignatureInvalid, got %v", err)
	}
}

// A DENY is an attestation too: it verifies, and the decision is readable.
// Verification says "this receipt is authentic", not "access was granted".
func TestSignerDenyVerifies(t *testing.T) {
	s, key := newTestSigner(t)

	env, _, err := s.SignPolicyBody(OperationKASRewrap, []byte(testPolicyBody), "u", DecisionDeny)
	if err != nil {
		t.Fatalf("sign: %v", err)
	}

	got, err := VerifyEnvelope(env, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("deny receipt should verify: %v", err)
	}
	if got.Decision != DecisionDeny {
		t.Fatalf("expected DENY, got %q", got.Decision)
	}
}
