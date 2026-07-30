package kas

// End-to-end test for the Attestable PDP well-known key publication
// (CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1): the PEM KAS
// publishes must round-trip back into an *ecdsa.PublicKey that verifies a real
// receipt. This closes the loop between the producer (kas.go publication +
// trust.AppendReceiptEnvelope) and the consumer (sdk.VerifyRewrapReceipt)
// through the exact serialized bytes a client fetches from
// GET /.well-known/opentdf-configuration.

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"testing"

	"github.com/opentdf/platform/lib/hashchain"
	kaspb "github.com/opentdf/platform/protocol/go/kas"
	otdf "github.com/opentdf/platform/sdk"
	"github.com/opentdf/platform/service/trust"
	"google.golang.org/protobuf/types/known/structpb"
)

// A minimal, valid base64 TDF policy body (same fixture used by the access-layer
// receipt tests). The producer and verifier must hash identical bytes.
const wellKnownTestPolicyBody = "eyJib2R5Ijp7ImRhdGFBdHRyaWJ1dGVzIjpbXX19"

func TestPublishedWellKnownPEMVerifiesRealReceipt(t *testing.T) {
	// Producer side: the signing key and its published key id.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("gen key: %v", err)
	}
	kid, err := hashchain.KeyThumbprint(&key.PublicKey)
	if err != nil {
		t.Fatalf("thumbprint: %v", err)
	}

	// Build the exact "kas" well-known payload KAS publishes, then push it
	// through the same structpb serialization the well-known HTTP handler uses,
	// so we consume precisely the bytes a client receives over the wire.
	cfg, err := receiptSigningKeyConfig(&key.PublicKey, kid)
	if err != nil {
		t.Fatalf("build well-known config: %v", err)
	}
	published, err := structpb.NewStruct(map[string]any{"kas": cfg})
	if err != nil {
		t.Fatalf("serialize well-known config: %v", err)
	}

	// Consumer side: dig the receipt_signing_key fields out of the fetched
	// configuration exactly as an SDK client would.
	fetched := published.AsMap()
	kasCfg, ok := fetched["kas"].(map[string]any)
	if !ok {
		t.Fatalf("well-known config missing 'kas' object: %T", fetched["kas"])
	}
	signingKey, ok := kasCfg["receipt_signing_key"].(map[string]any)
	if !ok {
		t.Fatalf("well-known 'kas' missing receipt_signing_key: %T", kasCfg["receipt_signing_key"])
	}
	if alg, _ := signingKey["alg"].(string); alg != "ES256" {
		t.Fatalf("expected alg ES256, got %q", signingKey["alg"])
	}
	publishedKID, _ := signingKey["kid"].(string)
	if publishedKID != kid {
		t.Fatalf("published kid mismatch: got %q, want %q", publishedKID, kid)
	}
	pemStr, ok := signingKey["public_key_pem"].(string)
	if !ok || pemStr == "" {
		t.Fatalf("well-known receipt_signing_key missing public_key_pem")
	}

	// Round-trip the published PEM back into an *ecdsa.PublicKey.
	block, _ := pem.Decode([]byte(pemStr))
	if block == nil {
		t.Fatal("failed to decode published PEM block")
	}
	if block.Type != pemBlockTypePublicKey {
		t.Fatalf("unexpected PEM block type %q", block.Type)
	}
	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		t.Fatalf("parse PKIX public key: %v", err)
	}
	parsedPub, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		t.Fatalf("published key is not *ecdsa.PublicKey: %T", pub)
	}

	// The key parsed from the published PEM must reproduce the published kid.
	parsedKID, err := hashchain.KeyThumbprint(parsedPub)
	if err != nil {
		t.Fatalf("thumbprint of parsed key: %v", err)
	}
	if parsedKID != publishedKID {
		t.Fatalf("parsed key thumbprint %q != published kid %q", parsedKID, publishedKID)
	}

	// Produce a REAL receipt via the same path the rewrap handler uses, then
	// verify it with the key recovered from the published PEM.
	const (
		testKASURL           = "https://kas.example.com/kas"
		testPlatformEndpoint = "https://platform.example.com"
	)
	signer, err := hashchain.NewSigner(key, testKASURL, testPlatformEndpoint)
	if err != nil {
		t.Fatalf("new signer: %v", err)
	}
	log := trust.NewLoggingKeyManager(nil, signer, nil)
	policyHash := hashchain.HashBase64URL([]byte(wellKnownTestPolicyBody))
	env, err := log.AppendReceiptEnvelope(hashchain.OperationKASRewrap, policyHash, "maya@example.com", hashchain.DecisionPermit)
	if err != nil {
		t.Fatalf("append receipt: %v", err)
	}

	result := &kaspb.KeyAccessRewrapResult{
		ReceiptEnvelope: &kaspb.KASReceiptEnvelope{Receipt: env.Receipt, Signature: env.Signature},
	}
	receipt, err := otdf.VerifyRewrapReceipt(result, wellKnownTestPolicyBody, parsedPub)
	if err != nil {
		t.Fatalf("verify receipt with published key: %v", err)
	}
	if receipt.Decision != hashchain.DecisionPermit {
		t.Fatalf("expected PERMIT, got %q", receipt.Decision)
	}
	if receipt.KASKeyID != publishedKID {
		t.Fatalf("receipt kas_key_id %q != published kid %q", receipt.KASKeyID, publishedKID)
	}
	if receipt.EntityID != "maya@example.com" {
		t.Fatalf("unexpected entity id %q", receipt.EntityID)
	}
	if receipt.KASURL != testKASURL {
		t.Fatalf("receipt kas_url %q != published %q", receipt.KASURL, testKASURL)
	}
	// This is what makes the receipt self-contained: platform_endpoint names the
	// origin serving the well-known document this key was just read from.
	if receipt.PlatformEndpoint != testPlatformEndpoint {
		t.Fatalf("receipt platform_endpoint %q != %q", receipt.PlatformEndpoint, testPlatformEndpoint)
	}
}
