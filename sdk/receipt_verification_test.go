// CONTRACT:github.com/opentdf/platform:I1-VERIFY-KAS-RECEIPT.1.0

package sdk

import (
	"crypto/ecdsa"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/opentdf/platform/lib/hashchain"
	"github.com/opentdf/platform/protocol/go/kas"
	"google.golang.org/protobuf/types/known/structpb"
)

// testPolicyID is the policy id the single-TDF decrypt path always uses
// (sdk/tdf.go); bulk overwrites it with policy-N.
const testPolicyID = "policy"

// The verifier binds a receipt to the policy body the client sent, so the
// request side of the pair matters as much as the response side.
func rewrapRequestFor(policyID, policyBody string) *kas.UnsignedRewrapRequest_WithPolicyRequest {
	return &kas.UnsignedRewrapRequest_WithPolicyRequest{
		Policy: &kas.UnsignedRewrapRequest_WithPolicy{
			Id:   policyID,
			Body: policyBody,
		},
	}
}

// rewrapResponseFor wraps results for the single-policy shape.
func rewrapResponseFor(results ...*kas.KeyAccessRewrapResult) *kas.RewrapResponse {
	return &kas.RewrapResponse{
		Responses: []*kas.PolicyRewrapResult{
			{PolicyId: testPolicyID, Results: results},
		},
	}
}

// resultWithTypedReceipt builds the rewrap result a current KAS returns: the
// receipt travels in the typed receipt_envelope proto field.
func resultWithTypedReceipt(t *testing.T, key *ecdsa.PrivateKey, kaoID string, r KASReceipt) *kas.KeyAccessRewrapResult {
	t.Helper()
	rc, sig := mkEnvelopeParts(t, key, r)
	return &kas.KeyAccessRewrapResult{
		KeyAccessObjectId: kaoID,
		Status:            statusPermit,
		ReceiptEnvelope:   &kas.KASReceiptEnvelope{Receipt: rc, Signature: sig},
	}
}

// Case 1: verification enabled and a valid receipt is present → unwrap proceeds.
func TestVerifyRewrapReceiptsValid(t *testing.T) {
	key := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, &key.PublicKey)

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{rewrapRequestFor(testPolicyID, testPolicyBody)}
	response := rewrapResponseFor(resultWithTypedReceipt(t, key, "kao-0", validReceipt()))

	if err := c.verifyRewrapReceipts(response, requests); err != nil {
		t.Fatalf("expected valid receipt to verify, got %v", err)
	}
}

// Case 2: verification enabled and the receipt has been tampered with → the
// whole unwrap fails, and the error names the offending KAO.
func TestVerifyRewrapReceiptsTampered(t *testing.T) {
	key := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, &key.PublicKey)

	result := resultWithTypedReceipt(t, key, "kao-7", validReceipt())

	// Flip a field in the receipt WITHOUT re-signing.
	receiptJSON, err := base64.RawURLEncoding.DecodeString(result.GetReceiptEnvelope().GetReceipt())
	if err != nil {
		t.Fatalf("decode receipt: %v", err)
	}
	var tampered KASReceipt
	if err := json.Unmarshal(receiptJSON, &tampered); err != nil {
		t.Fatalf("unmarshal receipt: %v", err)
	}
	tampered.Decision = "DENY"
	tj, err := json.Marshal(tampered)
	if err != nil {
		t.Fatalf("marshal tampered receipt: %v", err)
	}
	result.ReceiptEnvelope.Receipt = base64.RawURLEncoding.EncodeToString(tj)

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{rewrapRequestFor(testPolicyID, testPolicyBody)}
	err = c.verifyRewrapReceipts(rewrapResponseFor(result), requests)
	if !errors.Is(err, ErrReceiptSignatureInvalid) {
		t.Fatalf("expected ErrReceiptSignatureInvalid, got %v", err)
	}
	if !strings.Contains(err.Error(), "kao-7") {
		t.Fatalf("expected error to name the failing kao, got %q", err)
	}
}

// Case 3: verification enabled but KAS returned no receipt (an older KAS that
// predates receipt support) → skipped silently, decrypt is not failed.
func TestVerifyRewrapReceiptsMissingIsSkipped(t *testing.T) {
	key := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, &key.PublicKey)

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{rewrapRequestFor(testPolicyID, testPolicyBody)}
	response := rewrapResponseFor(&kas.KeyAccessRewrapResult{
		KeyAccessObjectId: "kao-0",
		Status:            statusPermit,
	})

	if err := c.verifyRewrapReceipts(response, requests); err != nil {
		t.Fatalf("expected a receipt-less response to be accepted, got %v", err)
	}
}

// Case 4: without WithReceiptVerification nothing is checked at all — not even
// a receipt that would obviously fail.
func TestVerifyRewrapReceiptsDisabled(t *testing.T) {
	other := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, nil)

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{rewrapRequestFor(testPolicyID, "a-completely-different-policy")}
	response := rewrapResponseFor(resultWithTypedReceipt(t, other, "kao-0", validReceipt())) // signed by the wrong key

	if err := c.verifyRewrapReceipts(response, requests); err != nil {
		t.Fatalf("expected no verification when disabled, got %v", err)
	}
}

// The legacy X-KAS-Receipt metadata carriage must verify identically.
func TestVerifyRewrapReceiptsMetadataFallback(t *testing.T) {
	key := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, &key.PublicKey)

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{rewrapRequestFor(testPolicyID, testPolicyBody)}
	response := rewrapResponseFor(&kas.KeyAccessRewrapResult{
		KeyAccessObjectId: "kao-0",
		Status:            statusPermit,
		Metadata: map[string]*structpb.Value{
			KASReceiptMetadataKey: structpb.NewStringValue(mkEnvelope(t, key, validReceipt())),
		},
	})

	if err := c.verifyRewrapReceipts(response, requests); err != nil {
		t.Fatalf("expected legacy metadata receipt to verify, got %v", err)
	}
}

// An authentic receipt for a different TDF must not be accepted.
func TestVerifyRewrapReceiptsPolicyMismatch(t *testing.T) {
	key := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, &key.PublicKey)

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{rewrapRequestFor(testPolicyID, "some-other-tdf-policy-body")}
	response := rewrapResponseFor(resultWithTypedReceipt(t, key, "kao-0", validReceipt()))

	err := c.verifyRewrapReceipts(response, requests)
	if !errors.Is(err, ErrReceiptPolicyMismatch) {
		t.Fatalf("expected ErrReceiptPolicyMismatch, got %v", err)
	}
}

// A single bad KAO fails the whole unwrap even when its siblings are fine, so a
// tampered receipt cannot be routed around via another split.
func TestVerifyRewrapReceiptsFailsClosedAcrossKAOs(t *testing.T) {
	key := mkKey(t)
	other := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, &key.PublicKey)

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{rewrapRequestFor(testPolicyID, testPolicyBody)}
	response := rewrapResponseFor(resultWithTypedReceipt(t, key, "kao-0", validReceipt()),
		resultWithTypedReceipt(t, other, "kao-1", validReceipt()), // wrong signer
	)

	err := c.verifyRewrapReceipts(response, requests)
	if !errors.Is(err, ErrReceiptSignatureInvalid) {
		t.Fatalf("expected the bad sibling KAO to fail the unwrap, got %v", err)
	}
	if !strings.Contains(err.Error(), "kao-1") {
		t.Fatalf("expected error to name kao-1, got %q", err)
	}
}

// Bulk decrypt sends several policies in one unwrap; each result must be bound
// to its own policy body, not to whichever one happens to be first.
func TestVerifyRewrapReceiptsMultiplePolicies(t *testing.T) {
	key := mkKey(t)
	c := newKASClient(nil, nil, nil, nil, nil, &key.PublicKey)

	const otherPolicyBody = "eyJib2R5Ijp7ImRhdGFBdHRyaWJ1dGVzIjpbIm90aGVyIl19fQ"
	otherReceipt := validReceipt()
	otherReceipt.TDFPolicyHash = hashchain.HashBase64URL([]byte(otherPolicyBody))

	requests := []*kas.UnsignedRewrapRequest_WithPolicyRequest{
		rewrapRequestFor("policy-0", testPolicyBody),
		rewrapRequestFor("policy-1", otherPolicyBody),
	}
	response := &kas.RewrapResponse{
		Responses: []*kas.PolicyRewrapResult{
			{PolicyId: "policy-0", Results: []*kas.KeyAccessRewrapResult{
				resultWithTypedReceipt(t, key, "kao-0", validReceipt()),
			}},
			{PolicyId: "policy-1", Results: []*kas.KeyAccessRewrapResult{
				resultWithTypedReceipt(t, key, "kao-0", otherReceipt),
			}},
		},
	}

	if err := c.verifyRewrapReceipts(response, requests); err != nil {
		t.Fatalf("expected each policy to bind to its own body, got %v", err)
	}

	// Swapping the receipts must be caught.
	response.Responses[1].Results[0] = resultWithTypedReceipt(t, key, "kao-0", validReceipt())
	if err := c.verifyRewrapReceipts(response, requests); !errors.Is(err, ErrReceiptPolicyMismatch) {
		t.Fatalf("expected ErrReceiptPolicyMismatch for a cross-bound receipt, got %v", err)
	}
}

// wellKnownServer serves the exact document shape service/kas publishes.
func wellKnownServer(t *testing.T, body any, status int) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/"+wellKnownConfigurationPath {
			http.NotFound(w, r)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(status)
		if err := json.NewEncoder(w).Encode(body); err != nil {
			t.Errorf("encode well-known body: %v", err)
		}
	}))
	t.Cleanup(srv.Close)
	return srv
}

func publishedKeyDocument(t *testing.T, pub *ecdsa.PublicKey, kid string) map[string]any {
	t.Helper()
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatalf("marshal public key: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	return map[string]any{
		kasWellKnown: map[string]any{
			receiptSigningKeyWellKnown: map[string]any{
				receiptSigningKeyID:  kid,
				"alg":                "ES256",
				receiptSigningKeyPEM: string(pemBytes),
			},
		},
	}
}

func TestFetchKASReceiptKey(t *testing.T) {
	key := mkKey(t)
	kid, err := hashchain.KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}
	srv := wellKnownServer(t, publishedKeyDocument(t, &key.PublicKey, kid), http.StatusOK)

	got, gotKID, err := FetchKASReceiptKey(srv.URL)
	if err != nil {
		t.Fatalf("expected fetch to succeed, got %v", err)
	}
	if gotKID != kid {
		t.Fatalf("kid mismatch: got %q, want %q", gotKID, kid)
	}
	if !got.Equal(&key.PublicKey) {
		t.Fatal("fetched key does not match the published key")
	}

	// The fetched key must actually verify a receipt signed by its private half.
	rc, sig := mkEnvelopeParts(t, key, validReceipt())
	result := &kas.KeyAccessRewrapResult{ReceiptEnvelope: &kas.KASReceiptEnvelope{Receipt: rc, Signature: sig}}
	if _, err := VerifyRewrapReceipt(result, testPolicyBody, got); err != nil {
		t.Fatalf("fetched key failed to verify a real receipt: %v", err)
	}
}

// A platform whose KAS predates receipt support publishes no signing key.
func TestFetchKASReceiptKeyNotPublished(t *testing.T) {
	for name, body := range map[string]any{
		"empty document":  map[string]any{},
		"no kas section":  map[string]any{"base_key": map[string]any{}},
		"kas without key": map[string]any{kasWellKnown: map[string]any{}},
		"empty pem": map[string]any{kasWellKnown: map[string]any{
			receiptSigningKeyWellKnown: map[string]any{receiptSigningKeyPEM: ""},
		}},
	} {
		t.Run(name, func(t *testing.T) {
			srv := wellKnownServer(t, body, http.StatusOK)
			if _, _, err := FetchKASReceiptKey(srv.URL); !errors.Is(err, ErrReceiptKeyNotFound) {
				t.Fatalf("expected ErrReceiptKeyNotFound, got %v", err)
			}
		})
	}
}

func TestFetchKASReceiptKeyMalformedPEM(t *testing.T) {
	body := map[string]any{kasWellKnown: map[string]any{
		receiptSigningKeyWellKnown: map[string]any{
			receiptSigningKeyID:  "k1",
			receiptSigningKeyPEM: "not-a-pem-block",
		},
	}}
	srv := wellKnownServer(t, body, http.StatusOK)
	if _, _, err := FetchKASReceiptKey(srv.URL); !errors.Is(err, ErrReceiptMalformed) {
		t.Fatalf("expected ErrReceiptMalformed, got %v", err)
	}
}

func TestFetchKASReceiptKeyTransportErrors(t *testing.T) {
	t.Run("non-200", func(t *testing.T) {
		srv := wellKnownServer(t, map[string]any{}, http.StatusServiceUnavailable)
		_, _, err := FetchKASReceiptKey(srv.URL)
		if err == nil || !strings.Contains(err.Error(), "unexpected status") {
			t.Fatalf("expected an unexpected-status error, got %v", err)
		}
	})

	t.Run("empty endpoint", func(t *testing.T) {
		if _, _, err := FetchKASReceiptKey("  "); err == nil {
			t.Fatal("expected an error for an empty platform endpoint")
		}
	})
}

func TestWellKnownConfigurationURL(t *testing.T) {
	for _, tc := range []struct{ in, want string }{
		{"http://localhost:8080", "http://localhost:8080/" + wellKnownConfigurationPath},
		{"http://localhost:8080/", "http://localhost:8080/" + wellKnownConfigurationPath},
		{"platform.example.com", "https://platform.example.com/" + wellKnownConfigurationPath},
	} {
		got, err := wellKnownConfigurationURL(tc.in)
		if err != nil {
			t.Fatalf("wellKnownConfigurationURL(%q): %v", tc.in, err)
		}
		if got != tc.want {
			t.Fatalf("wellKnownConfigurationURL(%q) = %q, want %q", tc.in, got, tc.want)
		}
	}
}

func TestWithReceiptVerificationOption(t *testing.T) {
	key := mkKey(t)

	var c config
	if c.receiptVerificationKey != nil {
		t.Fatal("expected receipt verification to be off by default")
	}
	WithReceiptVerification(&key.PublicKey)(&c)
	if c.receiptVerificationKey != &key.PublicKey {
		t.Fatal("expected WithReceiptVerification to store the key on the config")
	}
}
