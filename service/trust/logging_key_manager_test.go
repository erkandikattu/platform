package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"sync"
	"testing"

	"github.com/opentdf/platform/lib/hashchain"
)

// testKASURL is the KAS endpoint embedded in receipts by the trust-package
// tests; testPlatformEndpoint is the platform base serving the well-known
// document. They differ deliberately — a receipt must carry both.
const (
	testKASURL           = "https://kas.example.com/kas"
	testPlatformEndpoint = "https://platform.example.com"
)

// stubKeyManager records calls so we can assert delegation.
type stubKeyManager struct {
	decryptCalls   int
	deriveCalls    int
	genSessCalls   int
	closeCalls     int
	returnDecryptE error
}

func (s *stubKeyManager) Name() string { return "stub" }

func (s *stubKeyManager) Decrypt(_ context.Context, _ KeyDetails, _ []byte, _ []byte) (ProtectedKey, error) {
	s.decryptCalls++
	return nil, s.returnDecryptE
}

func (s *stubKeyManager) DeriveKey(_ context.Context, _ KeyDetails, _ []byte, _ elliptic.Curve) (ProtectedKey, error) {
	s.deriveCalls++
	return nil, nil //nolint:nilnil // test stub: delegation is asserted via call count, not the return value
}

func (s *stubKeyManager) GenerateECSessionKey(_ context.Context, _ string) (Encapsulator, error) {
	s.genSessCalls++
	return nil, nil //nolint:nilnil // test stub: delegation is asserted via call count, not the return value
}

func (s *stubKeyManager) Close() { s.closeCalls++ }

// newTestSigner returns a signer over a fresh P-256 key, plus the key itself so
// tests can verify with its public half.
func newTestSigner(t *testing.T) (*hashchain.Signer, *ecdsa.PrivateKey) {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	s, err := hashchain.NewSigner(k, testKASURL, testPlatformEndpoint)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	return s, k
}

func TestLoggingKeyManagerDelegates(t *testing.T) {
	stub := &stubKeyManager{}
	signer, _ := newTestSigner(t)
	m := NewLoggingKeyManager(stub, signer, nil)

	if m.Name() != "stub" {
		t.Fatalf("expected delegated name, got %q", m.Name())
	}
	if _, err := m.Decrypt(context.Background(), nil, nil, nil); err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if _, err := m.DeriveKey(context.Background(), nil, nil, elliptic.P256()); err != nil {
		t.Fatalf("derive: %v", err)
	}
	if _, err := m.GenerateECSessionKey(context.Background(), ""); err != nil {
		t.Fatalf("gensess: %v", err)
	}
	m.Close()

	if stub.decryptCalls != 1 || stub.deriveCalls != 1 || stub.genSessCalls != 1 || stub.closeCalls != 1 {
		t.Fatalf("delegation counts wrong: %+v", stub)
	}
}

func TestLoggingKeyManagerNilInner(t *testing.T) {
	signer, _ := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)
	if _, err := m.Decrypt(context.Background(), nil, nil, nil); !errors.Is(err, ErrNoInnerManager) {
		t.Fatalf("expected ErrNoInnerManager, got %v", err)
	}
}

// A nil signer disables receipts without disabling the manager: rewraps still
// serve, AppendReceiptEnvelope just errors and the log stays empty.
func TestLoggingKeyManagerNilSigner(t *testing.T) {
	m := NewLoggingKeyManager(&stubKeyManager{}, nil, nil)
	if _, err := m.AppendReceiptEnvelope(hashchain.OperationKASRewrap, "h", "u", hashchain.DecisionPermit); err == nil {
		t.Fatal("expected an error when appending with no signer")
	}
	if entries := m.Entries(); entries != nil {
		t.Fatalf("expected nil entries with no signer, got %d", len(entries))
	}
	if _, err := m.Decrypt(context.Background(), nil, nil, nil); err != nil {
		t.Fatalf("decrypt should still delegate with no signer: %v", err)
	}
}

func TestAppendReceiptChain(t *testing.T) {
	signer, _ := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)

	const n = 4
	for i := range n {
		policyHash := hashchain.HashBase64URL([]byte("policy"))
		if _, err := m.AppendReceiptEnvelope(hashchain.OperationKASRewrap, policyHash, "user", hashchain.DecisionPermit); err != nil {
			t.Fatalf("append %d: %v", i, err)
		}
	}

	entries := m.Entries()
	if len(entries) != n {
		t.Fatalf("expected %d entries, got %d", n, len(entries))
	}
	if entries[0].LogSequenceNumber != 0 || entries[0].PrevEntryHash != "" {
		t.Fatalf("first entry wrong: seq=%d prev=%q", entries[0].LogSequenceNumber, entries[0].PrevEntryHash)
	}
	if entries[0].KASURL != testKASURL {
		t.Fatalf("expected kas_url %q, got %q", testKASURL, entries[0].KASURL)
	}
	if entries[0].PlatformEndpoint != testPlatformEndpoint {
		t.Fatalf("expected platform_endpoint %q, got %q", testPlatformEndpoint, entries[0].PlatformEndpoint)
	}
	if err := hashchain.VerifyChainContinuity(entries); err != nil {
		t.Fatalf("chain continuity: %v", err)
	}
}

func TestAppendReceiptConcurrent(t *testing.T) {
	signer, _ := newTestSigner(t)
	m := NewLoggingKeyManager(nil, signer, nil)

	const goroutines = 16
	const perG = 32
	var wg sync.WaitGroup
	wg.Add(goroutines)
	for g := range goroutines {
		go func(_ int) {
			defer wg.Done()
			for range perG {
				_, err := m.AppendReceiptEnvelope(hashchain.OperationKASRewrap, "h", "u", hashchain.DecisionPermit)
				if err != nil {
					t.Errorf("append: %v", err)
				}
			}
		}(g)
	}
	wg.Wait()

	entries := m.Entries()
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
	// The in-order log must itself be a valid chain.
	if err := hashchain.VerifyChainContinuity(entries); err != nil {
		t.Fatalf("chain continuity under concurrency: %v", err)
	}
}
