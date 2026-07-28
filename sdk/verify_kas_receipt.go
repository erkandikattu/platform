// CONTRACT:github.com/opentdf/platform:I1-VERIFY-KAS-RECEIPT.1.0
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0

package sdk

import (
	"crypto/ecdsa"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/opentdf/platform/lib/hashchain"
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

// KASReceipt is the signed decision record defined by
// CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0. It is an alias for
// the canonical hashchain.Receipt type so the SDK and the KAS server share a
// single schema definition (the package is stdlib-only and importable across
// modules from lib/hashchain).
type KASReceipt = hashchain.Receipt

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

	// Layer 2: base64url(receipt_json).
	receiptJSON, err := base64.RawURLEncoding.DecodeString(env.Receipt)
	if err != nil {
		return nil, fmt.Errorf("%w: decode receipt: %w", ErrReceiptMalformed, err)
	}

	// Verify signature over the exact receipt bytes BEFORE trusting any field.
	// hashchain.VerifySignature decodes the base64url signature internally; map
	// its result onto the SDK's exported error sentinels.
	if err := hashchain.VerifySignature(kasPublicKey, receiptJSON, env.Signature); err != nil {
		if errors.Is(err, hashchain.ErrSignatureInvalid) {
			return nil, ErrReceiptSignatureInvalid
		}
		return nil, fmt.Errorf("%w: decode signature: %w", ErrReceiptMalformed, err)
	}

	var receipt KASReceipt
	if err := json.Unmarshal(receiptJSON, &receipt); err != nil {
		return nil, fmt.Errorf("%w: unmarshal receipt: %w", ErrReceiptMalformed, err)
	}

	// Bind the (authentic) receipt to the policy the caller holds.
	expectedPolicyHash := hashchain.HashBase64URL([]byte(tdfPolicyBody))
	if receipt.TDFPolicyHash != expectedPolicyHash {
		return &receipt, fmt.Errorf("%w: expected %s, got %s",
			ErrReceiptPolicyMismatch, expectedPolicyHash, receipt.TDFPolicyHash)
	}

	return &receipt, nil
}
