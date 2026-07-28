// CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.0
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0
//
// Package hashchain provides the append-only, hash-chained, ECDSA-signed
// decision-receipt primitives used by the Attestable PDP PoC.
//
// It is intentionally dependency-light: it imports only the Go standard
// library. This is a hard invariant — the package is designed to be reused
// verbatim by PoC 2 (Authenticated Change Log for Data Harbor), which lives in
// a separate repository and will vendor/copy this package rather than import
// it. Do not add platform-internal imports here.
//
// The hashing scheme is SHA-256 with base64url (no padding) encoding
// everywhere; signatures are ECDSA P-256 over the SHA-256 digest, DER-encoded
// and base64url-encoded. See CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0
// for the wire schema.
package hashchain

import (
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// Operation types recorded in a receipt. PoC 1 only ever emits
// OperationKASRewrap; the field is operation-agnostic so PoC 2 / PRE can extend
// it without a schema change.
const (
	OperationKASRewrap = "KAS_REWRAP"
)

// Decision values recorded in a receipt.
//
// PERMIT and DENY are genuine policy access decisions. INDETERMINATE records
// that KAS did not reach a policy decision for the KAO (e.g. an internal error,
// a malformed request, or a KAO that never reached policy evaluation); it exists
// so a receipt never signs "DENY" for something that was not actually a policy
// denial. The value set is open for additive extension (DD4/DD5).
const (
	DecisionPermit        = "PERMIT"
	DecisionDeny          = "DENY"
	DecisionIndeterminate = "INDETERMINATE"
)

// Sentinel errors. Both are matchable with errors.Is.
var (
	// ErrSignatureInvalid indicates a signature did not verify over the given
	// receipt bytes. It is distinct from a decode error.
	ErrSignatureInvalid = errors.New("hashchain: signature verification failed")
	// ErrChainBroken indicates a sequence gap or prev-hash mismatch was found
	// while verifying chain continuity.
	ErrChainBroken = errors.New("hashchain: chain continuity broken")
)

// Receipt is the canonical, signed decision record. Field order here defines
// the canonical JSON byte sequence that is hashed (for chaining) and signed —
// changing the field order or JSON tags breaks every existing signature and
// requires a major version bump of
// CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0.
type Receipt struct {
	OperationType     string `json:"operation_type"`
	TDFPolicyHash     string `json:"tdf_policy_hash"`
	EntityID          string `json:"entity_id"`
	Decision          string `json:"decision"`
	Timestamp         string `json:"timestamp"`
	LogSequenceNumber uint64 `json:"log_sequence_number"`
	PrevEntryHash     string `json:"prev_entry_hash"`
	KASKeyID          string `json:"kas_key_id"`
	// KASURL is the public endpoint of the KAS that produced this receipt. It
	// makes a receipt self-contained: a holder can resolve which KAS signed it
	// and where to fetch the verifying key (from that KAS's
	// GET /.well-known/opentdf-configuration), then match kas_key_id. The URL is
	// self-asserted by KAS but covered by the signature, so it cannot be altered
	// undetected; trust still roots in the verifier trusting that KAS's key. MAY
	// be empty if the KAS could not determine its own URL (receipts remain
	// verifiable, just not self-locating). Appended last to preserve the
	// canonical field order of earlier receipts.
	KASURL string `json:"kas_url"`
}

// HashBase64URL returns base64url(SHA-256(data)) with no padding.
func HashBase64URL(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}

// MarshalReceipt returns the canonical JSON encoding of a Receipt. This exact
// byte sequence is what gets hashed (for chaining) and signed. It is the single
// source of truth for the bytes-on-the-wire; callers must not re-marshal with a
// different encoder.
func MarshalReceipt(r Receipt) ([]byte, error) {
	b, err := json.Marshal(r)
	if err != nil {
		return nil, fmt.Errorf("hashchain: marshal receipt: %w", err)
	}
	return b, nil
}

// ComputeReceiptHash returns HashBase64URL of the canonical receipt JSON. This
// is the value a subsequent entry stores in PrevEntryHash.
func ComputeReceiptHash(receiptJSON []byte) string {
	return HashBase64URL(receiptJSON)
}

// SignReceipt signs receiptJSON with ECDSA P-256 (SHA-256), returning
// base64url(DER signature) with no padding.
func SignReceipt(priv *ecdsa.PrivateKey, receiptJSON []byte) (string, error) {
	if priv == nil {
		return "", errors.New("hashchain: nil signing key")
	}
	digest := sha256.Sum256(receiptJSON)
	sig, err := ecdsa.SignASN1(rand.Reader, priv, digest[:])
	if err != nil {
		return "", fmt.Errorf("hashchain: sign: %w", err)
	}
	return base64.RawURLEncoding.EncodeToString(sig), nil
}

// VerifySignature verifies a base64url(DER) ECDSA signature over receiptJSON.
// It returns nil on success, ErrSignatureInvalid if the signature does not
// verify, or a wrapped decode error if signatureB64URL is not valid base64url.
func VerifySignature(pub *ecdsa.PublicKey, receiptJSON []byte, signatureB64URL string) error {
	if pub == nil {
		return errors.New("hashchain: nil public key")
	}
	sig, err := base64.RawURLEncoding.DecodeString(signatureB64URL)
	if err != nil {
		return fmt.Errorf("hashchain: decode signature: %w", err)
	}
	digest := sha256.Sum256(receiptJSON)
	if !ecdsa.VerifyASN1(pub, digest[:], sig) {
		return ErrSignatureInvalid
	}
	return nil
}

// VerifyChainContinuity checks that receipts form a valid chain:
//   - the first entry has PrevEntryHash == "" and its LogSequenceNumber is the
//     starting sequence,
//   - each subsequent entry's LogSequenceNumber is exactly one greater than the
//     previous,
//   - each subsequent entry's PrevEntryHash equals ComputeReceiptHash of the
//     previous entry's canonical JSON.
//
// An empty slice is vacuously valid.
//
// IMPORTANT: continuity alone provides NO authenticity or tamper-evidence. It
// only proves the receipts link together internally — an attacker who fabricates
// or rewrites an entire log (recomputing every PrevEntryHash) produces a chain
// that passes this check. To detect tampering, callers MUST pair continuity with
// per-receipt signature verification: verify each receipt's signature with
// VerifySignature against the KAS public key. The signature is what binds each
// entry to the KAS signing key (which an attacker does not hold); continuity then
// proves those signed entries appear in an unbroken, correctly ordered sequence.
// Verifying continuity without signatures, or signatures without continuity, is
// insufficient — both are required for a trustworthy log.
func VerifyChainContinuity(receipts []Receipt) error {
	if len(receipts) == 0 {
		return nil
	}
	if receipts[0].PrevEntryHash != "" {
		return fmt.Errorf("%w: first entry prev_entry_hash must be empty", ErrChainBroken)
	}
	for i := 1; i < len(receipts); i++ {
		prev := receipts[i-1]
		cur := receipts[i]
		if cur.LogSequenceNumber != prev.LogSequenceNumber+1 {
			return fmt.Errorf("%w: sequence gap at index %d (prev=%d, cur=%d)",
				ErrChainBroken, i, prev.LogSequenceNumber, cur.LogSequenceNumber)
		}
		prevJSON, err := MarshalReceipt(prev)
		if err != nil {
			return err
		}
		if cur.PrevEntryHash != ComputeReceiptHash(prevJSON) {
			return fmt.Errorf("%w: prev_entry_hash mismatch at index %d", ErrChainBroken, i)
		}
	}
	return nil
}

// KeyThumbprint returns the KAS key ID: base64url(SHA-256(DER
// SubjectPublicKeyInfo)) of the public key, with no padding.
func KeyThumbprint(pub *ecdsa.PublicKey) (string, error) {
	if pub == nil {
		return "", errors.New("hashchain: nil public key")
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", fmt.Errorf("hashchain: marshal public key: %w", err)
	}
	return HashBase64URL(der), nil
}
