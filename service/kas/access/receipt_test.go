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

// testKASURL is the KAS endpoint embedded in receipts produced by these tests.
const testKASURL = "https://kas.example.com"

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
		ReceiptLog:          trust.NewLoggingKeyManager(nil, key, kid, testKASURL, nil),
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

func extractReceipt(t *testing.T, resp *kaspb.RewrapResponse, kaoID string) string {
	t.Helper()
	for _, pr := range resp.GetResponses() {
		for _, kao := range pr.GetResults() {
			if kao.GetKeyAccessObjectId() == kaoID {
				v, ok := kao.GetMetadata()[kasReceiptHeader]
				if !ok {
					t.Fatalf("no %s metadata for KAO %s", kasReceiptHeader, kaoID)
				}
				return v.GetStringValue()
			}
		}
	}
	t.Fatalf("KAO %s not found", kaoID)
	return ""
}

func TestReceiptInjectedAndVerifies(t *testing.T) {
	p, key := newReceiptProvider(t)
	resp := &kaspb.RewrapResponse{}
	policyBodies := map[string]string{"policy-1": testPolicyBody}

	p.addResultsToResponse(context.Background(), resp, sampleResults(), "user@example.com", policyBodies)

	// PERMIT KAO
	permitEnv := extractReceipt(t, resp, "kao-permit")
	r, err := otdf.VerifyKASReceipt(permitEnv, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("permit receipt verify: %v", err)
	}
	if r.Decision != hashchain.DecisionPermit {
		t.Fatalf("expected PERMIT, got %q", r.Decision)
	}
	if r.EntityID != "user@example.com" {
		t.Fatalf("expected entity id, got %q", r.EntityID)
	}
	if r.KASURL != testKASURL {
		t.Fatalf("expected self-contained kas_url %q, got %q", testKASURL, r.KASURL)
	}

	// DENY KAO
	denyEnv := extractReceipt(t, resp, "kao-deny")
	rd, err := otdf.VerifyKASReceipt(denyEnv, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("deny receipt verify: %v", err)
	}
	if rd.Decision != hashchain.DecisionDeny {
		t.Fatalf("expected DENY, got %q", rd.Decision)
	}

	// Wrong policy body is detected.
	if _, err := otdf.VerifyKASReceipt(permitEnv, "different-policy", &key.PublicKey); !errors.Is(err, otdf.ErrReceiptPolicyMismatch) {
		t.Fatalf("expected policy mismatch, got %v", err)
	}
}

// TestReceiptFromTypedProtoField verifies the receipt is readable and
// verifiable from the typed KeyAccessRewrapResult.receipt_envelope proto field,
// and that the dual-write leaves both the typed field and the legacy
// X-KAS-Receipt metadata entry carrying the same receipt.
func TestReceiptFromTypedProtoField(t *testing.T) {
	p, key := newReceiptProvider(t)
	resp := &kaspb.RewrapResponse{}
	policyBodies := map[string]string{"policy-1": testPolicyBody}

	p.addResultsToResponse(context.Background(), resp, sampleResults(), "user@example.com", policyBodies)

	kao := indexKAOs(resp)["kao-permit"]
	if kao == nil {
		t.Fatal("kao-permit not found")
	}

	// The typed field is populated.
	env := kao.GetReceiptEnvelope()
	if env == nil || env.GetReceipt() == "" || env.GetSignature() == "" {
		t.Fatalf("expected populated typed receipt_envelope, got %+v", env)
	}

	// It verifies via the typed-first entry point.
	fromTyped, err := otdf.VerifyRewrapReceipt(kao, testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("verify from typed field: %v", err)
	}
	if fromTyped.Decision != hashchain.DecisionPermit {
		t.Fatalf("expected PERMIT from typed field, got %q", fromTyped.Decision)
	}
	if fromTyped.KASURL != testKASURL {
		t.Fatalf("expected kas_url %q from typed field, got %q", testKASURL, fromTyped.KASURL)
	}

	// Dual-write: the legacy metadata entry is still present and carries the
	// identical receipt.
	metaVal, ok := kao.GetMetadata()[kasReceiptHeader]
	if !ok || metaVal.GetStringValue() == "" {
		t.Fatal("expected legacy X-KAS-Receipt metadata to remain populated")
	}
	fromMeta, err := otdf.VerifyKASReceipt(metaVal.GetStringValue(), testPolicyBody, &key.PublicKey)
	if err != nil {
		t.Fatalf("verify from metadata: %v", err)
	}
	if *fromTyped != *fromMeta {
		t.Fatalf("typed and metadata receipts differ:\n typed=%+v\n meta =%+v", *fromTyped, *fromMeta)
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
		env := extractReceipt(t, resp, kaoID)
		r, err := otdf.VerifyKASReceipt(env, testPolicyBody, &key.PublicKey)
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
		// Identical status and key material — the only thing a metadata-ignoring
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
		// Plain response must NOT carry a receipt; receipt response must — in
		// both the legacy metadata entry and the typed proto field.
		if _, has := plainKAO.GetMetadata()[kasReceiptHeader]; has {
			t.Fatalf("plain response unexpectedly has a metadata receipt for KAO %s", id)
		}
		if plainKAO.GetReceiptEnvelope() != nil {
			t.Fatalf("plain response unexpectedly has a typed receipt for KAO %s", id)
		}
		if _, has := rcptKAO.GetMetadata()[kasReceiptHeader]; !has {
			t.Fatalf("receipt response missing metadata receipt for KAO %s", id)
		}
		if rcptKAO.GetReceiptEnvelope() == nil {
			t.Fatalf("receipt response missing typed receipt for KAO %s", id)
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
		ReceiptLog:          trust.NewLoggingKeyManager(nil, key, kid, testKASURL, nil),
	}
	benchAddResults(b, p)
}

// BenchmarkRewrapWithoutReceipt is the baseline (ReceiptLog nil). The delta
// between the two benchmarks is the added latency per rewrap.
func BenchmarkRewrapWithoutReceipt(b *testing.B) {
	benchAddResults(b, &Provider{})
}
