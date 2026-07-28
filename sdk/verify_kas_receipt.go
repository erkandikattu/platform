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
	"github.com/opentdf/platform/protocol/go/kas"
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
	// ErrReceiptMissing indicates the rewrap result carried no receipt in either
	// the typed proto field or the legacy X-KAS-Receipt metadata entry.
	ErrReceiptMissing = errors.New("kas receipt: no receipt present")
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

	// The envelope's two fields are the base64url receipt + signature — the same
	// pair carried directly by the typed proto transport.
	return verifyReceiptParts(env.Receipt, env.Signature, tdfPolicyBody, kasPublicKey)
}

// VerifyRewrapReceipt verifies the KAS decision receipt on a rewrap result,
// preferring the typed receipt_envelope proto field and falling back to the
// legacy X-KAS-Receipt metadata entry (produced by KAS instances that predate
// the typed field). It returns ErrReceiptMissing when neither transport carries
// a receipt. Verification semantics are identical to VerifyKASReceipt.
func VerifyRewrapReceipt(result *kas.KeyAccessRewrapResult, tdfPolicyBody string, kasPublicKey *ecdsa.PublicKey) (*KASReceipt, error) {
	if kasPublicKey == nil {
		return nil, fmt.Errorf("%w: nil KAS public key", ErrReceiptMalformed)
	}
	if result == nil {
		return nil, ErrReceiptMissing
	}

	// Prefer the typed field: its receipt/signature are the base64url pair
	// directly, without the metadata carriage's outer base64(JSON) wrapping.
	if env := result.GetReceiptEnvelope(); env != nil && env.GetReceipt() != "" {
		return verifyReceiptParts(env.GetReceipt(), env.GetSignature(), tdfPolicyBody, kasPublicKey)
	}

	// Fall back to the legacy metadata carriage (older KAS instances).
	if v, ok := result.GetMetadata()[KASReceiptMetadataKey]; ok && v.GetStringValue() != "" {
		return VerifyKASReceipt(v.GetStringValue(), tdfPolicyBody, kasPublicKey)
	}

	return nil, ErrReceiptMissing
}

// verifyReceiptParts verifies a receipt from its two envelope fields:
// receiptB64url is base64url(canonical receipt JSON) and signatureB64url is
// base64url(DER ECDSA signature). It decodes the receipt, verifies the signature
// over the exact receipt bytes BEFORE trusting any field, then binds the
// authentic receipt to the caller's policy body. Shared by both the typed proto
// and legacy metadata transports so verification semantics stay identical.
func verifyReceiptParts(receiptB64url, signatureB64url, tdfPolicyBody string, kasPublicKey *ecdsa.PublicKey) (*KASReceipt, error) {
	receiptJSON, err := base64.RawURLEncoding.DecodeString(receiptB64url)
	if err != nil {
		return nil, fmt.Errorf("%w: decode receipt: %w", ErrReceiptMalformed, err)
	}

	// hashchain.VerifySignature decodes the base64url signature internally; map
	// its result onto the SDK's exported error sentinels.
	if err := hashchain.VerifySignature(kasPublicKey, receiptJSON, signatureB64url); err != nil {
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
