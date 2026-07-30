// CONTRACT:github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2
// Data model: CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1

package trust

import (
	"context"
	"crypto/elliptic"
	"errors"
	"log/slog"

	"github.com/opentdf/platform/lib/hashchain"
	"github.com/opentdf/platform/service/logger"
)

// ErrNoInnerManager is returned when a KeyManager operation is invoked on a
// LoggingKeyManager that was constructed as a log host only (nil inner).
var ErrNoInnerManager = errors.New("trust: logging key manager has no inner key manager")

// ReceiptEnvelope is a signed KAS decision receipt in structured form: the same
// two fields carried by the typed proto kas.KASReceiptEnvelope, which is the
// sole transport. It is an alias of hashchain.Envelope so the service and any
// out-of-tree verifier name one type. See
// CONTRACT:github.com/opentdf/platform:D1-KAS-RECEIPT.1.1.
type ReceiptEnvelope = hashchain.Envelope

// LoggingKeyManager wraps a trust.KeyManager and hosts the per-KAS-instance,
// append-only, hash-chained receipt log used by the Attestable PDP PoC.
//
// The wrapper intercepts the rewrap-path crypto operations (Decrypt, DeriveKey)
// and delegates them unchanged to the inner manager. Independently, it exposes
// AppendReceiptEnvelope, which the KAS rewrap handler calls per
// key-access-object to obtain a signed, chained receipt envelope for injection
// into the response.
//
// Signing, chain state, and the log itself belong to the embedded
// hashchain.Signer; this type adds only KeyManager delegation and platform
// logging. Callers that need receipts without a KeyManager should use
// hashchain.Signer directly.
type LoggingKeyManager struct {
	inner  KeyManager
	signer *hashchain.Signer
	logger *logger.Logger
}

// NewLoggingKeyManager constructs a LoggingKeyManager over signer.
//
// inner may be nil to create a log-host-only instance (used on paths where
// interception is not wired but receipts are still produced from the rewrap
// handler); in that case the KeyManager methods return ErrNoInnerManager.
//
// signer may be nil to disable receipts entirely; AppendReceiptEnvelope then
// returns an error and the KAS continues to serve rewraps without receipts. The
// signer carries the signing key, its derived key ID, and the kas_url /
// platform_endpoint stamped into each receipt — see hashchain.NewSigner.
func NewLoggingKeyManager(inner KeyManager, signer *hashchain.Signer, l *logger.Logger) *LoggingKeyManager {
	return &LoggingKeyManager{
		inner:  inner,
		signer: signer,
		logger: l,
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

// AppendReceiptEnvelope builds the next chained receipt for a single decision,
// signs it, appends it to the log, and returns the structured envelope the
// rewrap handler attaches to the typed proto response field.
//
// The sequence number and prev-entry-hash chain are maintained per
// LoggingKeyManager instance (per-KAS-instance) across all decisions — not
// per-KAO or per-request — and concurrent callers receive unique, gap-free
// sequence numbers. Both properties come from the underlying hashchain.Signer.
func (m *LoggingKeyManager) AppendReceiptEnvelope(operationType, tdfPolicyHash, entityID, decision string) (ReceiptEnvelope, error) {
	if m.signer == nil {
		return ReceiptEnvelope{}, errors.New("trust: logging key manager has no signing key")
	}

	env, receipt, err := m.signer.Sign(operationType, tdfPolicyHash, entityID, decision)
	if err != nil {
		return ReceiptEnvelope{}, err
	}

	if m.logger != nil {
		m.logger.Debug("appended kas decision receipt",
			slog.Uint64("log_sequence_number", receipt.LogSequenceNumber),
			slog.String("decision", decision),
		)
	}

	return env, nil
}

// Entries returns a defensive copy of the current receipt log, for tests and
// inspection. Returns nil when receipts are disabled (nil signer).
func (m *LoggingKeyManager) Entries() []hashchain.Receipt {
	if m.signer == nil {
		return nil
	}
	return m.signer.Entries()
}
