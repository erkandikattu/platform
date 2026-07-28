// CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.0
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0

package trust

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"sync"
	"time"

	"github.com/opentdf/platform/lib/hashchain"
	"github.com/opentdf/platform/service/logger"
)

// ErrNoInnerManager is returned when a KeyManager operation is invoked on a
// LoggingKeyManager that was constructed as a log host only (nil inner).
var ErrNoInnerManager = errors.New("trust: logging key manager has no inner key manager")

// ReceiptEnvelope is a signed KAS decision receipt in structured form. Receipt
// is base64url(canonical receipt JSON) and Signature is base64url(DER ECDSA
// signature) — the same two fields carried by the typed proto
// kas.KASReceiptEnvelope. The JSON tags define the legacy metadata carriage
// form produced by Encode. See
// CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.0: the metadata string
// value is base64(JSON(envelope)), and the two inner fields are base64url.
type ReceiptEnvelope struct {
	Receipt   string `json:"receipt"`   // base64url(receipt_json)
	Signature string `json:"signature"` // base64url(DER ECDSA signature)
}

// Encode returns the legacy metadata carriage form of the envelope:
// base64(JSON(envelope)), the value injected under the X-KAS-Receipt metadata
// key of a rewrap result. The typed proto transport carries Receipt and
// Signature directly and does not use this wrapping.
func (e ReceiptEnvelope) Encode() (string, error) {
	envJSON, err := json.Marshal(e)
	if err != nil {
		return "", fmt.Errorf("trust: marshal receipt envelope: %w", err)
	}
	return base64.StdEncoding.EncodeToString(envJSON), nil
}

// LoggingKeyManager wraps a trust.KeyManager and hosts the per-KAS-instance,
// append-only, hash-chained receipt log used by the Attestable PDP PoC.
//
// The wrapper intercepts the rewrap-path crypto operations (Decrypt, DeriveKey)
// and delegates them unchanged to the inner manager. Independently, it exposes
// AppendReceipt, which the KAS rewrap handler calls per key-access-object to
// obtain a signed, chained receipt envelope for injection into the response.
//
// The append-only log is an in-memory, mutex-protected slice. This is PoC scope
// only; production requires a persistent append-only backend (see
// CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.0 "Future evolution").
type LoggingKeyManager struct {
	inner        KeyManager
	signingKey   *ecdsa.PrivateKey
	signingKeyID string
	kasURL       string
	logger       *logger.Logger

	mu       sync.Mutex
	log      []hashchain.Receipt
	nextSeq  uint64
	prevHash string
}

// NewLoggingKeyManager constructs a LoggingKeyManager. inner may be nil to
// create a log-host-only instance (used on paths where interception is not
// wired but receipts are still produced from the rewrap handler); in that case
// the KeyManager methods return ErrNoInnerManager.
//
// kasURL is the KAS's own public endpoint, embedded in every receipt so a
// holder can locate the issuing KAS and its verifying key. It may be empty when
// the URL is unknown; receipts then omit kas_url but remain verifiable.
func NewLoggingKeyManager(inner KeyManager, signingKey *ecdsa.PrivateKey, signingKeyID, kasURL string, l *logger.Logger) *LoggingKeyManager {
	return &LoggingKeyManager{
		inner:        inner,
		signingKey:   signingKey,
		signingKeyID: signingKeyID,
		kasURL:       kasURL,
		logger:       l,
	}
}

// Name returns the inner manager's name so delegation is transparent to the
// DelegatingKeyService lookup. Falls back to a descriptive name when hosting a
// log only.
func (m *LoggingKeyManager) Name() string {
	if m.inner != nil {
		return m.inner.Name()
	}
	return "LoggingKeyManager"
}

// Decrypt intercepts the rewrap-path decrypt operation and delegates to the
// inner manager. Behavior (result and error) is identical to the wrapped
// manager — the receipt is produced separately, in the rewrap handler.
func (m *LoggingKeyManager) Decrypt(ctx context.Context, key KeyDetails, ciphertext, ephemeralPublicKey []byte) (ProtectedKey, error) {
	if m.inner == nil {
		return nil, ErrNoInnerManager
	}
	if m.logger != nil {
		m.logger.TraceContext(ctx, "logging key manager: decrypt intercepted")
	}
	return m.inner.Decrypt(ctx, key, ciphertext, ephemeralPublicKey)
}

// DeriveKey intercepts the rewrap-path derive operation and delegates to the
// inner manager.
func (m *LoggingKeyManager) DeriveKey(ctx context.Context, key KeyDetails, ephemeralPublicKeyBytes []byte, curve elliptic.Curve) (ProtectedKey, error) {
	if m.inner == nil {
		return nil, ErrNoInnerManager
	}
	if m.logger != nil {
		m.logger.TraceContext(ctx, "logging key manager: derive intercepted")
	}
	return m.inner.DeriveKey(ctx, key, ephemeralPublicKeyBytes, curve)
}

// GenerateECSessionKey delegates to the inner manager. Per design decision 2 it
// is not part of the receipt path (the EC session key is generated directly in
// the rewrap handler, not through the key delegator).
func (m *LoggingKeyManager) GenerateECSessionKey(ctx context.Context, ephemeralPublicKey string) (Encapsulator, error) {
	if m.inner == nil {
		return nil, ErrNoInnerManager
	}
	return m.inner.GenerateECSessionKey(ctx, ephemeralPublicKey)
}

// Close releases the inner manager's resources.
func (m *LoggingKeyManager) Close() {
	if m.inner != nil {
		m.inner.Close()
	}
}

// AppendReceipt builds the next chained receipt for a single decision, signs
// it, appends it to the in-memory log, and returns the base64(JSON) envelope to
// inject into the rewrap response metadata. It is a thin convenience wrapper
// over AppendReceiptEnvelope for callers that only need the legacy metadata
// carriage form.
func (m *LoggingKeyManager) AppendReceipt(operationType, tdfPolicyHash, entityID, decision string) (string, error) {
	env, err := m.AppendReceiptEnvelope(operationType, tdfPolicyHash, entityID, decision)
	if err != nil {
		return "", err
	}
	return env.Encode()
}

// AppendReceiptEnvelope builds the next chained receipt for a single decision,
// signs it, appends it to the in-memory log, and returns the structured
// envelope. The rewrap handler uses this form to dual-write the receipt into
// both the typed proto field and the legacy X-KAS-Receipt metadata entry.
//
// The sequence number and prev-entry-hash chain are maintained per
// LoggingKeyManager instance (per-KAS-instance) across all decisions — not
// per-KAO or per-request. The whole operation is performed under a single mutex
// so concurrent callers receive unique, gap-free sequence numbers.
func (m *LoggingKeyManager) AppendReceiptEnvelope(operationType, tdfPolicyHash, entityID, decision string) (ReceiptEnvelope, error) {
	if m.signingKey == nil {
		return ReceiptEnvelope{}, errors.New("trust: logging key manager has no signing key")
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	receipt := hashchain.Receipt{
		OperationType:     operationType,
		TDFPolicyHash:     tdfPolicyHash,
		EntityID:          entityID,
		Decision:          decision,
		Timestamp:         time.Now().UTC().Format(time.RFC3339),
		LogSequenceNumber: m.nextSeq,
		PrevEntryHash:     m.prevHash,
		KASKeyID:          m.signingKeyID,
		KASURL:            m.kasURL,
	}

	receiptJSON, err := hashchain.MarshalReceipt(receipt)
	if err != nil {
		return ReceiptEnvelope{}, err
	}

	sig, err := hashchain.SignReceipt(m.signingKey, receiptJSON)
	if err != nil {
		return ReceiptEnvelope{}, err
	}

	env := ReceiptEnvelope{
		Receipt:   base64.RawURLEncoding.EncodeToString(receiptJSON),
		Signature: sig,
	}

	// Commit to the log only after all fallible steps succeed, so a failure
	// never advances the chain (leaving a gap the verifier would flag).
	m.log = append(m.log, receipt)
	m.nextSeq++
	m.prevHash = hashchain.ComputeReceiptHash(receiptJSON)

	if m.logger != nil {
		m.logger.Debug("appended kas decision receipt",
			slog.Uint64("log_sequence_number", receipt.LogSequenceNumber),
			slog.String("decision", decision),
		)
	}

	return env, nil
}

// Entries returns a defensive copy of the current receipt log, for tests and
// inspection.
func (m *LoggingKeyManager) Entries() []hashchain.Receipt {
	m.mu.Lock()
	defer m.mu.Unlock()
	return slices.Clone(m.log)
}
