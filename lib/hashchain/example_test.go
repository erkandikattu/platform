package hashchain_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"fmt"

	"github.com/opentdf/platform/lib/hashchain"
)

// The complete sign-and-verify round trip, with no KAS, no SDK, and no rewrap
// RPC — the package needs only a key and the policy body.
func Example_signAndVerify() {
	// The issuer holds an ECDSA P-256 private key. In the platform this is the
	// KAS receipt signing key, published at
	// GET /.well-known/opentdf-configuration for verifiers to fetch.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}

	signer, err := hashchain.NewSigner(key,
		"https://kas.example.com/kas",  // kas_url: which service issued this
		"https://platform.example.com", // platform_endpoint: where its key is published
	)
	if err != nil {
		panic(err)
	}

	// Sign a decision. The policy body is hashed into the receipt, binding the
	// attestation to the exact policy that was evaluated.
	policyBody := []byte(`{"body":{"dataAttributes":[]}}`)
	envelope, _, err := signer.SignPolicyBody(
		hashchain.OperationKASRewrap,
		policyBody,
		"maya@example.com",
		hashchain.DecisionPermit,
	)
	if err != nil {
		panic(err)
	}

	// The verifier holds the envelope, the same policy body, and the issuer's
	// public key. It needs nothing else — verification is offline.
	receipt, err := hashchain.VerifyEnvelope(envelope, string(policyBody), &key.PublicKey)
	if err != nil {
		panic(err)
	}

	fmt.Println("decision:", receipt.Decision)
	fmt.Println("entity:", receipt.EntityID)
	fmt.Println("sequence:", receipt.LogSequenceNumber)
	fmt.Println("key id matches signer:", receipt.KASKeyID == signer.KeyID())

	// Output:
	// decision: PERMIT
	// entity: maya@example.com
	// sequence: 0
	// key id matches signer: true
}

// Receipts from one Signer form a tamper-evident chain. Continuity proves the
// entries link together in order; signatures prove they are authentic. Both are
// required — see VerifyChainContinuity.
func Example_verifyChain() {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		panic(err)
	}
	signer, err := hashchain.NewSigner(key, "https://kas.example.com/kas", "https://platform.example.com")
	if err != nil {
		panic(err)
	}

	for _, entity := range []string{"maya", "ravi", "chen"} {
		if _, _, err := signer.SignPolicyBody(
			hashchain.OperationKASRewrap,
			[]byte(`{"body":{"dataAttributes":[]}}`),
			entity,
			hashchain.DecisionPermit,
		); err != nil {
			panic(err)
		}
	}

	entries := signer.Entries()
	if err := hashchain.VerifyChainContinuity(entries); err != nil {
		panic(err)
	}

	fmt.Println("entries:", len(entries))
	fmt.Println("chain intact:", true)

	// Output:
	// entries: 3
	// chain intact: true
}
