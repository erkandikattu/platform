// CONTRACT:github.com/opentdf/platform:I1-VERIFY-KAS-RECEIPT.1.0
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1

package sdk

import (
	"crypto/ecdsa"
	"errors"

	"github.com/opentdf/platform/lib/hashchain"
	"github.com/opentdf/platform/protocol/go/kas"
)

// Receipt verification errors. All are exported sentinels for errors.Is.
//
// The first four alias lib/hashchain's sentinels: verification itself lives in
// that package so the platform SDK and out-of-tree verifiers share one
// implementation. Aliasing (rather than wrapping) keeps errors.Is working
// against either package's name.
var (
	// ErrReceiptMalformed indicates the receipt envelope or receipt document
	// could not be decoded (bad base64url or bad JSON).
	ErrReceiptMalformed = hashchain.ErrMalformed
	// ErrReceiptSignatureInvalid indicates the ECDSA signature did not verify
	// over the receipt bytes.
	ErrReceiptSignatureInvalid = hashchain.ErrSignatureInvalid
	// ErrReceiptPolicyMismatch indicates the receipt's tdf_policy_hash does not
	// match the supplied TDF policy body.
	ErrReceiptPolicyMismatch = hashchain.ErrPolicyMismatch
	// ErrReceiptKeyIDMismatch indicates the receipt's kas_key_id does not match
	// the thumbprint of the key that verified its signature.
	ErrReceiptKeyIDMismatch = hashchain.ErrKeyIDMismatch
	// ErrReceiptMissing indicates the rewrap result carried no receipt. This one
	// is SDK-local: it is a transport concern, not a verification outcome.
	ErrReceiptMissing = errors.New("kas receipt: no receipt present")
)

// KASReceipt is the signed decision record defined by
// CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1. It is an alias for
// the canonical hashchain.Receipt type so the SDK and the KAS server share a
// single schema definition (the package is stdlib-only and importable across
// modules from lib/hashchain).
type KASReceipt = hashchain.Receipt

// VerifyRewrapReceipt verifies the signed KAS decision receipt carried on a
// rewrap result and binds it to the policy the caller holds.
//
//	result        — a KeyAccessRewrapResult from a rewrap response
//	tdfPolicyBody — the policy body the client holds; must be the same bytes KAS
//	                hashed (the base64 policy string from the KAO)
//	kasPublicKey  — the KAS receipt signing public key (ECDSA P-256), typically
//	                from FetchKASReceiptKey
//
// It returns the parsed receipt and a nil error iff the signature is authentic,
// the receipt's kas_key_id matches the signing key, and its tdf_policy_hash
// matches SHA-256(tdfPolicyBody). Results carrying no receipt yield
// ErrReceiptMissing. The function performs no I/O.
//
// Verification semantics live in hashchain.VerifyReceipt; this function only
// unpacks the proto transport.
func VerifyRewrapReceipt(result *kas.KeyAccessRewrapResult, tdfPolicyBody string, kasPublicKey *ecdsa.PublicKey) (*KASReceipt, error) {
	if result == nil {
		return nil, ErrReceiptMissing
	}
	env := result.GetReceiptEnvelope()
	if env == nil || env.GetReceipt() == "" {
		return nil, ErrReceiptMissing
	}
	return hashchain.VerifyReceipt(env.GetReceipt(), env.GetSignature(), tdfPolicyBody, kasPublicKey)
}
