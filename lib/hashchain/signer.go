// CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1

package hashchain

import (
	"crypto/ecdsa"
	"encoding/base64"
	"errors"
	"fmt"
	"slices"
	"sync"
	"time"
)

// Envelope is a signed receipt in wire form: the canonical receipt JSON and the
// signature over it, both base64url-encoded with no padding. These are the same
// two fields carried by the typed proto kas.KASReceiptEnvelope, which is the
// sole transport on the rewrap path. See
// CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1.
type Envelope struct {
	Receipt   string `json:"receipt"`   // base64url(canonical receipt JSON)
	Signature string `json:"signature"` // base64url(DER ECDSA signature)
}

// Signer produces signed, hash-chained receipts. It owns the signing key, the
// issuer identity fields stamped into every receipt, and the append-only chain
// state (sequence number and previous-entry hash).
//
// Signer is the counterpart to VerifyReceipt/VerifyEnvelope: together they are a
// complete, transport-free, stdlib-only sign-and-verify pair, usable without a
// KAS, an SDK, or a rewrap RPC.
//
// A Signer is safe for concurrent use. Each Sign holds a single mutex for the
// whole operation, so concurrent callers receive unique, gap-free sequence
// numbers.
//
// The chain is per-Signer. Two Signers, even over the same key, produce two
// independent chains that will not verify as one via VerifyChainContinuity.
//
// The in-memory log returned by Entries is PoC scope only; production requires a
// persistent append-only backend (see
// CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2 "Future
// evolution").
type Signer struct {
	priv             *ecdsa.PrivateKey
	keyID            string
	kasURL           string
	platformEndpoint string

	mu       sync.Mutex
	log      []Receipt
	nextSeq  uint64
	prevHash string
}

// NewSigner returns a Signer that signs with priv and stamps kasURL and
// platformEndpoint into every receipt it produces.
//
// The key ID is derived from priv via KeyThumbprint rather than supplied by the
// caller. This is deliberate: kas_key_id is checked against the thumbprint of
// the verifying key, so a Signer whose declared key ID did not match its own key
// would produce receipts that fail verification with ErrKeyIDMismatch. Deriving
// it here makes that state unrepresentable.
//
// kasURL identifies the issuing KAS service and may carry a path
// (https://host/kas). platformEndpoint is the public base URL of the platform
// hosting it — the origin serving GET /.well-known/opentdf-configuration, where
// the verifying key is published. The two are distinct and a verifier resolving
// a key from a receipt needs platformEndpoint. Either may be empty when unknown;
// receipts then carry an empty field but remain verifiable, just not
// self-locating.
//
// Returns an error if priv is nil or its public key cannot be marshalled.
func NewSigner(priv *ecdsa.PrivateKey, kasURL, platformEndpoint string) (*Signer, error) {
	if priv == nil {
		return nil, errors.New("hashchain: nil signing key")
	}
	keyID, err := KeyThumbprint(&priv.PublicKey)
	if err != nil {
		return nil, fmt.Errorf("hashchain: derive key id: %w", err)
	}
	return &Signer{
		priv:             priv,
		keyID:            keyID,
		kasURL:           kasURL,
		platformEndpoint: platformEndpoint,
	}, nil
}

// KeyID returns the thumbprint of the signing key, which is the kas_key_id
// stamped into every receipt this Signer produces. It is the value to publish
// alongside the public key.
func (s *Signer) KeyID() string {
	return s.keyID
}

// Sign builds the next chained receipt for a single decision, signs it, appends
// it to the log, and returns the wire envelope alongside the receipt that was
// signed.
//
// tdfPolicyHash must be HashBase64URL of the policy body — use SignPolicyBody to
// have that computed for you.
//
// The log advances only if every fallible step succeeds, so a signing failure
// never leaves a sequence gap that a verifier would flag as a broken chain.
func (s *Signer) Sign(operationType, tdfPolicyHash, entityID, decision string) (Envelope, Receipt, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	receipt := Receipt{
		OperationType:     operationType,
		TDFPolicyHash:     tdfPolicyHash,
		EntityID:          entityID,
		Decision:          decision,
		Timestamp:         time.Now().UTC().Format(time.RFC3339),
		LogSequenceNumber: s.nextSeq,
		PrevEntryHash:     s.prevHash,
		KASKeyID:          s.keyID,
		KASURL:            s.kasURL,
		PlatformEndpoint:  s.platformEndpoint,
	}

	receiptJSON, err := MarshalReceipt(receipt)
	if err != nil {
		return Envelope{}, Receipt{}, err
	}

	sig, err := SignReceipt(s.priv, receiptJSON)
	if err != nil {
		return Envelope{}, Receipt{}, err
	}

	// Commit to the log only after all fallible steps succeed, so a failure never
	// advances the chain (leaving a gap the verifier would flag).
	s.log = append(s.log, receipt)
	s.nextSeq++
	s.prevHash = ComputeReceiptHash(receiptJSON)

	return Envelope{
		Receipt:   base64.RawURLEncoding.EncodeToString(receiptJSON),
		Signature: sig,
	}, receipt, nil
}

// SignPolicyBody is Sign with the policy hash computed from the policy body. It
// is the symmetric counterpart to VerifyReceipt/VerifyEnvelope, which also take
// the body rather than the hash, and is the recommended entry point for callers
// that hold the body itself.
//
// tdfPolicyBody must be the exact bytes a verifier will later hold; any
// difference produces ErrPolicyMismatch at verification time.
func (s *Signer) SignPolicyBody(operationType string, tdfPolicyBody []byte, entityID, decision string) (Envelope, Receipt, error) {
	return s.Sign(operationType, HashBase64URL(tdfPolicyBody), entityID, decision)
}

// Entries returns a defensive copy of the receipts signed so far, in chain
// order. The result is suitable for passing to VerifyChainContinuity.
func (s *Signer) Entries() []Receipt {
	s.mu.Lock()
	defer s.mu.Unlock()
	return slices.Clone(s.log)
}

// VerifyEnvelope verifies a signed receipt in its wire form and binds it to the
// policy the caller holds. It is the direct counterpart to Signer.Sign: what one
// produces, the other consumes.
//
// It is a convenience over VerifyReceipt with identical semantics — see that
// function for the full check order and the errors returned.
func VerifyEnvelope(env Envelope, tdfPolicyBody string, pub *ecdsa.PublicKey) (*Receipt, error) {
	return VerifyReceipt(env.Receipt, env.Signature, tdfPolicyBody, pub)
}
