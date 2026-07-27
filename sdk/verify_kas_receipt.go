// CONTRACT:github.com/opentdf/platform:I1-VERIFY-KAS-RECEIPT.1.0
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0

package sdk

import (
	"crypto/ecdsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
)

// KASReceiptMetadataKey is the KeyAccessRewrapResult metadata key under which
// KAS attaches a signed decision receipt.
const KASReceiptMetadataKey = "X-KAS-Receipt"

// Receipt verification errors. All are exported sentinels for errors.Is.
var (
	// ErrReceiptMalformed indicates the receipt envelope or receipt document
	// could not be decoded (bad base64 or JSON).
	ErrReceiptMalformed = errors.New("kas receipt: malformed")
	// ErrReceiptSignatureInvalid indicates the ECDSA signature did not verify
	// over the receipt bytes.
	ErrReceiptSignatureInvalid = errors.New("kas receipt: signature verification failed")
	// ErrReceiptPolicyMismatch indicates the receipt's tdf_policy_hash does not
	// match the supplied TDF policy body.
	ErrReceiptPolicyMismatch = errors.New("kas receipt: policy hash mismatch")
)

// KASReceipt mirrors the signed decision record defined by
// CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0. It is an SDK-local
// copy: the SDK deliberately does
// not import service internals (they live in a different module and are
// internal-scoped), so the schema is kept in sync here by contract.
type KASReceipt struct {
	OperationType     string `json:"operation_type"`
	TDFPolicyHash     string `json:"tdf_policy_hash"`
	EntityID          string `json:"entity_id"`
	Decision          string `json:"decision"`
	Timestamp         string `json:"timestamp"`
	LogSequenceNumber uint64 `json:"log_sequence_number"`
	PrevEntryHash     string `json:"prev_entry_hash"`
	KASKeyID          string `json:"kas_key_id"`
	// KASURL is the issuing KAS's public endpoint (may be empty on older
	// receipts or when the KAS could not determine its own URL). It lets a holder
	// locate which KAS signed the receipt and where to fetch the verifying key.
	KASURL string `json:"kas_url"`
}

// receiptEnvelope is the value carried under the X-KAS-Receipt metadata key:
// the metadata string is base64(JSON(envelope)); the two inner fields are
// base64url (no padding). Mirrors trust.receiptEnvelope on the server.
type receiptEnvelope struct {
	Receipt   string `json:"receipt"`
	Signature string `json:"signature"`
}

// VerifyKASReceipt verifies a KAS decision receipt offline.
//
//	receiptMetadataValue — the string stored under the "X-KAS-Receipt" metadata
//	                       key of a KeyAccessRewrapResult (base64(JSON envelope)).
//	tdfPolicyBody        — the policy body the client holds; must be the same
//	                       bytes KAS hashed (the base64 policy string from the KAO).
//	kasPublicKey         — the KAS receipt signing public key (ECDSA P-256),
//	                       typically fetched from the KAS well-known configuration.
//
// It returns the parsed receipt and a nil error iff the signature is authentic
// AND the receipt's tdf_policy_hash matches SHA-256(tdfPolicyBody). The
// signature is checked before the policy hash, so a tampered receipt reports
// ErrReceiptSignatureInvalid rather than a policy mismatch. The function
// performs no I/O.
func VerifyKASReceipt(receiptMetadataValue, tdfPolicyBody string, kasPublicKey *ecdsa.PublicKey) (*KASReceipt, error) {
	if kasPublicKey == nil {
		return nil, fmt.Errorf("%w: nil KAS public key", ErrReceiptMalformed)
	}

	// Layer 1: base64(JSON envelope).
	envJSON, err := base64.StdEncoding.DecodeString(receiptMetadataValue)
	if err != nil {
		return nil, fmt.Errorf("%w: decode envelope: %w", ErrReceiptMalformed, err)
	}
	var env receiptEnvelope
	if err := json.Unmarshal(envJSON, &env); err != nil {
		return nil, fmt.Errorf("%w: unmarshal envelope: %w", ErrReceiptMalformed, err)
	}

	// Layer 2: base64url(receipt_json) and base64url(signature).
	receiptJSON, err := base64.RawURLEncoding.DecodeString(env.Receipt)
	if err != nil {
		return nil, fmt.Errorf("%w: decode receipt: %w", ErrReceiptMalformed, err)
	}
	sig, err := base64.RawURLEncoding.DecodeString(env.Signature)
	if err != nil {
		return nil, fmt.Errorf("%w: decode signature: %w", ErrReceiptMalformed, err)
	}

	// Verify signature over the exact receipt bytes BEFORE trusting any field.
	digest := sha256.Sum256(receiptJSON)
	if !ecdsa.VerifyASN1(kasPublicKey, digest[:], sig) {
		return nil, ErrReceiptSignatureInvalid
	}

	var receipt KASReceipt
	if err := json.Unmarshal(receiptJSON, &receipt); err != nil {
		return nil, fmt.Errorf("%w: unmarshal receipt: %w", ErrReceiptMalformed, err)
	}

	// Bind the (authentic) receipt to the policy the caller holds.
	expectedPolicyHash := hashBase64URL([]byte(tdfPolicyBody))
	if receipt.TDFPolicyHash != expectedPolicyHash {
		return &receipt, fmt.Errorf("%w: expected %s, got %s",
			ErrReceiptPolicyMismatch, expectedPolicyHash, receipt.TDFPolicyHash)
	}

	return &receipt, nil
}

// hashBase64URL returns base64url(SHA-256(data)) with no padding. Must match the
// server's hashchain.HashBase64URL byte-for-byte.
func hashBase64URL(data []byte) string {
	sum := sha256.Sum256(data)
	return base64.RawURLEncoding.EncodeToString(sum[:])
}
