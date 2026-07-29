package access

// Tests for the Attestable PDP receipt injection on the rewrap response path
// (CONTRACT:C1-LOGGING-KEY-MANAGER / D1-KAS-RECEIPT / I1-VERIFY-KAS-RECEIPT):
//   - injected receipts verify end-to-end via the SDK,
//   - injection is additive only (backward compatibility),
//   - benchmark of added latency per rewrap.

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"errors"
	"testing"

	"github.com/opentdf/platform/lib/hashchain"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/trust"
)

const testPolicyBody = "eyJib2R5Ijp7ImRhdGFBdHRyaWJ1dGVzIjpbXX19"

// testKASURL is the KAS endpoint embedded in receipts produced by these tests;
// testPlatformEndpoint is the platform base that publishes the signing key.
const (
	testKASURL           = "https://kas.example.com/kas"
	testPlatformEndpoint = "https://platform.example.com"
)

func newReceiptProvider(t *testing.T) (*Provider, *ecdsa.PrivateKey) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	kid, err := hashchain.KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	p := &Provider{
		ReceiptSigningKey:   key,
		ReceiptSigningKeyID: kid,
		ReceiptLog:          trust.NewLoggingKeyManager(nil, key, kid, testKASURL, testPlatformEndpoint, nil),
	}
	return p, key
}

func sampleResults() policyKAOResults {
	return policyKAOResults{
		"policy-1": {
			"kao-permit": kaoResult{ID: "kao-permit", Encapped: []byte("wrapped-key-bytes")},
			// Genuine policy denial (403) → attested as DENY.
			"kao-deny": kaoResult{ID: "kao-deny", Error: err403("forbidden")},
		},
	}
}

// kaoWithReceipt locates a KAO in the response and asserts the typed
// receipt_envelope field — the sole receipt transport — is populated.
func kaoWithReceipt(t *testing.T, resp *kaspb.RewrapResponse, kaoID string) *kaspb.KeyAccessRewrapResult {
	t.Helper()
	kao, ok := indexKAOs(resp)[kaoID]
	if !ok {
		t.Fatalf("KAO %s not found", kaoID)
	}
	env := kao.GetReceiptEnvelope()
	if env == nil || env.GetReceipt() == "" || env.GetSignature() == "" {
		t.Fatalf("KAO %s has no receipt envelope, got %+v", kaoID, env)
	}
	return kao
}

func TestReceiptInjectedAndVerifies(t *testing.T) {
	p, key := newReceiptProvider(t)
	resp := &kaspb.RewrapResponse{}
	policyBodies := map[string]string{"policy-1": testPolicyBody}

	p.addResultsToResponse(context.Background(), resp, sampleResults(), "user@example.com", policyBodies)

	// PERMIT KAO
	permit := kaoWithReceipt(t, resp, "kao-permit")
	r, err := otdf.VerifyRewrapReceipt(permit, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("permit receipt verify: %v", err)
	}
	if r.Decision != hashchain.DecisionPermit {
		t.Fatalf("expected PERMIT, got %q", r.Decision)
	}
	if r.EntityID != "user@example.com" {
		t.Fatalf("expected entity id, got %q", r.EntityID)
	}

	// DENY KAO
	deny := kaoWithReceipt(t, resp, "kao-deny")
	rd, err := otdf.VerifyRewrapReceipt(deny, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("deny receipt verify: %v", err)
	}
	if rd.Decision != hashchain.DecisionDeny {
		t.Fatalf("expected DENY, got %q", rd.Decision)
	}

	// Wrong policy body is detected.
	if _, err := otdf.VerifyRewrapReceipt(permit, "different-policy", &key.PublicKey); !errors.Is(err, otdf.ErrReceiptPolicyMismatch) {
		t.Fatalf("expected policy mismatch, got %v", err)
	}
}

// A receipt must be self-locating: on its own it names the issuing KAS and the
// platform whose well-known document publishes the key that verifies it.
func TestReceiptCarriesItsOwnEndpoints(t *testing.T) {
	p, key := newReceiptProvider(t)
	resp := &kaspb.RewrapResponse{}
	policyBodies := map[string]string{"policy-1": testPolicyBody}

	p.addResultsToResponse(context.Background(), resp, sampleResults(), "user@example.com", policyBodies)

	r, err := otdf.VerifyRewrapReceipt(kaoWithReceipt(t, resp, "kao-permit"), testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("verify: %v", err)
	}
	if r.KASURL != testKASURL {
		t.Errorf("expected kas_url %q, got %q", testKASURL, r.KASURL)
	}
	if r.PlatformEndpoint != testPlatformEndpoint {
		t.Errorf("expected platform_endpoint %q, got %q", testPlatformEndpoint, r.PlatformEndpoint)
	}
}

// A KAO that failed for a non-policy reason (internal error, malformed request,
// or never processed) must NOT be signed as DENY — it is attested as
// INDETERMINATE so the receipt never claims a policy denial that did not happen.
func TestReceiptIndeterminateForNonPolicyFailure(t *testing.T) {
	p, key := newReceiptProvider(t)
	resp := &kaspb.RewrapResponse{}
	policyBodies := map[string]string{"policy-1": testPolicyBody}

	results := policyKAOResults{
		"policy-1": {
			// err400 is a request/tamper failure, not a policy decision.
			"kao-badreq": kaoResult{ID: "kao-badreq", Error: err400("bad request")},
			// err500 is an internal failure, not a policy decision.
			"kao-internal": kaoResult{ID: "kao-internal", Error: err500("internal error")},
			// No error and no wrapped key: never processed by KAS.
			"kao-unprocessed": kaoResult{ID: "kao-unprocessed"},
		},
	}

	p.addResultsToResponse(context.Background(), resp, results, "user@example.com", policyBodies)

	for _, kaoID := range []string{"kao-badreq", "kao-internal", "kao-unprocessed"} {
		r, err := otdf.VerifyRewrapReceipt(kaoWithReceipt(t, resp, kaoID), testPolicyBody, &key.PublicKey)
		if err != nil {
			t.Fatalf("%s receipt verify: %v", kaoID, err)
		}
		if r.Decision != hashchain.DecisionIndeterminate {
			t.Fatalf("%s: expected INDETERMINATE, got %q", kaoID, r.Decision)
		}
	}
}

// Backward compatibility: a client that reads only kas_wrapped_key and ignores
// metadata receives identical key material whether or not receipts are enabled.
func TestReceiptBackwardCompatible(t *testing.T) {
	policyBodies := map[string]string{"policy-1": testPolicyBody}

	// Without attestation (ReceiptLog nil).
	plain := &Provider{}
	respPlain := &kaspb.RewrapResponse{}
	plain.addResultsToResponse(context.Background(), respPlain, sampleResults(), "user", policyBodies)

	// With attestation.
	p, _ := newReceiptProvider(t)
	respRcpt := &kaspb.RewrapResponse{}
	p.addResultsToResponse(context.Background(), respRcpt, sampleResults(), "user", policyBodies)

	plainKAOs := indexKAOs(respPlain)
	rcptKAOs := indexKAOs(respRcpt)

	for id, plainKAO := range plainKAOs {
		rcptKAO, ok := rcptKAOs[id]
		if !ok {
			t.Fatalf("KAO %s missing in receipt response", id)
		}
		// Identical status and key material — the only thing a receipt-unaware
		// client ever reads.
		if plainKAO.GetStatus() != rcptKAO.GetStatus() {
			t.Fatalf("status changed for KAO %s: %q vs %q", id, plainKAO.GetStatus(), rcptKAO.GetStatus())
		}
		if string(plainKAO.GetKasWrappedKey()) != string(rcptKAO.GetKasWrappedKey()) {
			t.Fatalf("kas_wrapped_key changed for KAO %s", id)
		}
		if plainKAO.GetError() != rcptKAO.GetError() {
			t.Fatalf("error changed for KAO %s", id)
		}
		// Attestation is purely additive: it populates receipt_envelope and
		// touches nothing else. With attestation off the field stays unset.
		if plainKAO.GetReceiptEnvelope() != nil {
			t.Fatalf("plain response unexpectedly has a receipt for KAO %s", id)
		}
		if rcptKAO.GetReceiptEnvelope() == nil {
			t.Fatalf("receipt response missing receipt for KAO %s", id)
		}
	}
}

func indexKAOs(resp *kaspb.RewrapResponse) map[string]*kaspb.KeyAccessRewrapResult {
	out := make(map[string]*kaspb.KeyAccessRewrapResult)
	for _, pr := range resp.GetResponses() {
		for _, kao := range pr.GetResults() {
			out[kao.GetKeyAccessObjectId()] = kao
		}
	}
	return out
}

func benchAddResults(b *testing.B, p *Provider) {
	b.Helper()
	policyBodies := map[string]string{"policy-1": testPolicyBody}
	results := sampleResults()
	ctx := context.Background()
	b.ReportAllocs()
	b.ResetTimer()
	for range b.N {
		resp := &kaspb.RewrapResponse{}
		p.addResultsToResponse(ctx, resp, results, "user@example.com", policyBodies)
	}
}

// BenchmarkRewrapWithReceipt measures the response-assembly path WITH receipt
// generation (two KAOs => two signed, chained receipts per iteration).
func BenchmarkRewrapWithReceipt(b *testing.B) {
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	kid, _ := hashchain.KeyThumbprint(&key.PublicKey)
	p := &Provider{
		ReceiptSigningKey:   key,
		ReceiptSigningKeyID: kid,
		ReceiptLog:          trust.NewLoggingKeyManager(nil, key, kid, testKASURL, testPlatformEndpoint, nil),
	}
	benchAddResults(b, p)
}

// BenchmarkRewrapWithoutReceipt is the baseline (ReceiptLog nil). The delta
// between the two benchmarks is the added latency per rewrap.
func BenchmarkRewrapWithoutReceipt(b *testing.B) {
	benchAddResults(b, &Provider{})
}
