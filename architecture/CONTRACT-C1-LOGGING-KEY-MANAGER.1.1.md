# CONTRACT-github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.1

**Version:** 1.1
**Status:** active
**Owner:** KAS / Attestable PDP PoC (intern, Virtru Phase 2)
**Type:** Component
**Cross-repo Promotability:** Yes — the `hashchain` sub-component is designed for reuse by PoC 2 (Authenticated Change Log for Data Harbor), which lives in a separate repository and will vendor/copy the package rather than import it.
**Source:** Context Brief — PoC 1: Attestable PDP Implementation (design decisions 3 & 4)

## Why this exists

Virtru's KAS today makes rewrap (access) decisions and records them only in server-side audit logs. A client must *trust* that the server logged what it actually did. This component makes every rewrap decision **cryptographically attestable**: it maintains an append-only, hash-chained log of signed decision receipts (inspired by Certificate Transparency / RFC 9162) so that any client can later verify — without contacting KAS again — that a specific decision was made, in a specific order, by a specific KAS signing key. It composes with [[CONTRACT-D1-KAS-RECEIPT]] (the wire schema it produces) and [[CONTRACT-I1-VERIFY-KAS-RECEIPT]] (the client-side verifier that consumes its output).

## Who needs this

- **`service/kas/access/rewrap.go`** (PoC 1, this repo) — calls `AppendReceiptEnvelope` per key-access-object during `addResultsToResponse` to obtain the signed, chained receipt envelope set on the rewrap response.
- **`service/kas/kas.go`** (`NewRegistration`, PoC 1) — constructs the `LoggingKeyManager`, wraps the underlying `trust.KeyManager`, and owns the ECDSA signing key lifecycle.
- **`lib/hashchain.VerifyReceipt`** (PoC 1, indirectly) — verifies the signature/hash produced here; see [[CONTRACT-I1-VERIFY-KAS-RECEIPT]].
- **Future Consumer — PoC 2 Data Harbor** (separate repo) — reuses the `hashchain` package (hash-chain + ECDSA sign/verify) for an Authenticated Change Log. The package MUST have zero dependencies on KAS/trust types.

## Scenarios (illustrative)

### Scenario 1 — Maya downloads a TDF and gets a receipt

Maya's client sends a rewrap request. KAS permits access, unwraps the DEK, and — per KAO — calls `AppendReceiptEnvelope(KAS_REWRAP, policyHash, entityID, "PERMIT")`. The `LoggingKeyManager` reserves the next sequence number, links `prev_entry_hash` to the previous log entry, stamps the receipt with its `kas_url` and `platform_endpoint`, signs the receipt JSON with the KAS ECDSA P-256 key, appends it to its in-memory log, and returns the structured envelope. rewrap.go sets it on `KeyAccessRewrapResult.receipt_envelope`. Maya's SDK later verifies it offline.

### Scenario 2 — receipt generation fails, rewrap still succeeds (failure path)

The signing step returns an error (e.g. malformed key). `AppendReceiptEnvelope` returns a non-nil error and a zero envelope, and the chain does not advance (no gap). rewrap.go logs a warning and produces the response **without** a receipt rather than failing the rewrap. Maya still gets her key material; only the attestation is absent. This preserves the "receipt is additive only" constraint.

### Scenario 3 — PoC 2 reuses the chain (cross-repo)

A Data Harbor engineer copies `lib/hashchain` into the Data Harbor repo. Because the package imports only the Go stdlib (`crypto/ecdsa`, `crypto/sha256`, `encoding/*`, `time`), it compiles unchanged and drives an append-only change log with the same continuity guarantees.

## Interfaces

```go
// Package github.com/opentdf/platform/lib/hashchain
// Pure, dependency-light utilities. Reused cross-repo by PoC 2.
package hashchain

// Receipt is the canonical, signed decision record. Field names and JSON tags
// are governed by CONTRACT-D1-KAS-RECEIPT.
type Receipt struct {
    OperationType     string `json:"operation_type"`
    TDFPolicyHash     string `json:"tdf_policy_hash"`
    EntityID          string `json:"entity_id"`
    Decision          string `json:"decision"`
    Timestamp         string `json:"timestamp"`
    LogSequenceNumber uint64 `json:"log_sequence_number"`
    PrevEntryHash     string `json:"prev_entry_hash"`
    KASKeyID          string `json:"kas_key_id"`
    KASURL            string `json:"kas_url"`
    PlatformEndpoint  string `json:"platform_endpoint"`
}

const (
    OperationKASRewrap    = "KAS_REWRAP"
    DecisionPermit        = "PERMIT"
    DecisionDeny          = "DENY"
    DecisionIndeterminate = "INDETERMINATE" // KAS reached no policy decision (error / malformed / unprocessed)
)

// HashBase64URL returns base64url(SHA-256(data)) with no padding.
func HashBase64URL(data []byte) string

// MarshalReceipt returns the canonical JSON encoding of a Receipt. This exact
// byte sequence is what gets hashed (for chaining) and signed.
func MarshalReceipt(r Receipt) ([]byte, error)

// ComputeReceiptHash returns HashBase64URL of the canonical receipt JSON. This
// is the value a subsequent entry stores in PrevEntryHash.
func ComputeReceiptHash(receiptJSON []byte) string

// SignReceipt signs receiptJSON with ECDSA P-256 (SHA-256), returning
// base64url(DER signature).
func SignReceipt(priv *ecdsa.PrivateKey, receiptJSON []byte) (string, error)

// VerifySignature verifies a base64url(DER) ECDSA signature over receiptJSON.
// Returns nil on success, ErrSignatureInvalid on mismatch, or a decode error.
func VerifySignature(pub *ecdsa.PublicKey, receiptJSON []byte, signatureB64URL string) error

// VerifyChainContinuity checks that receipts form a valid chain: sequence
// numbers are strictly monotonic from the first entry, and each entry's
// PrevEntryHash equals ComputeReceiptHash of the previous entry's canonical
// JSON. The first entry MUST have PrevEntryHash == "".
func VerifyChainContinuity(receipts []Receipt) error

// KeyThumbprint returns the KAS key ID: base64url(SHA-256(DER(SubjectPublicKeyInfo))).
func KeyThumbprint(pub *ecdsa.PublicKey) (string, error)

// VerifyReceipt is the full offline verification of one receipt: decode,
// check the signature BEFORE trusting any field, then bind the receipt to the
// policy it claims to be about and to the key that signed it. Owned by
// CONTRACT-I1-VERIFY-KAS-RECEIPT; it lives here so a verifier needs nothing
// beyond this package.
func VerifyReceipt(receiptB64URL, signatureB64URL, tdfPolicyBody string, pub *ecdsa.PublicKey) (*Receipt, error)
```

```go
// Package github.com/opentdf/platform/service/trust
// LoggingKeyManager wraps a trust.KeyManager and hosts the per-KAS-instance
// append-only receipt log.
type LoggingKeyManager struct { /* unexported fields */ }

// ReceiptEnvelope is the signed receipt in structured form — the same two
// strings carried by the typed proto kas.KASReceiptEnvelope.
type ReceiptEnvelope struct {
    Receipt   string // base64url(receipt_json)
    Signature string // base64url(DER ECDSA signature)
}

// kasURL identifies the issuing KAS service; platformEndpoint is the public
// base URL of the platform serving the well-known document that publishes the
// signing key. They are distinct (kasURL may carry a path) and either may be
// empty when unknown.
func NewLoggingKeyManager(
    inner KeyManager,
    signingKey *ecdsa.PrivateKey,
    signingKeyID string,
    kasURL string,
    platformEndpoint string,
    l *logger.Logger,
) *LoggingKeyManager

// KeyManager methods — Decrypt and DeriveKey are the intercepted rewrap-path
// operations; both delegate to inner after recording a debug trace.
func (m *LoggingKeyManager) Name() string
func (m *LoggingKeyManager) Decrypt(ctx context.Context, key KeyDetails, ciphertext, ephemeralPublicKey []byte) (ProtectedKey, error)
func (m *LoggingKeyManager) DeriveKey(ctx context.Context, key KeyDetails, ephemeralPublicKeyBytes []byte, curve elliptic.Curve) (ProtectedKey, error)
func (m *LoggingKeyManager) GenerateECSessionKey(ctx context.Context, ephemeralPublicKey string) (Encapsulator, error)
func (m *LoggingKeyManager) Close()

// AppendReceiptEnvelope builds the next chained receipt, signs it, appends it
// to the in-memory log, and returns the structured envelope the rewrap handler
// sets on the typed proto response field. See CONTRACT-D1-KAS-RECEIPT for the
// receipt shape.
func (m *LoggingKeyManager) AppendReceiptEnvelope(operationType, tdfPolicyHash, entityID, decision string) (ReceiptEnvelope, error)

// Entries returns a defensive copy of the current log (for tests/inspection).
func (m *LoggingKeyManager) Entries() []hashchain.Receipt
```

## Behavioral Contracts

| Behavior | Specification |
|----------|--------------|
| First `AppendReceiptEnvelope` | `log_sequence_number == 0`, `prev_entry_hash == ""` |
| Subsequent `AppendReceiptEnvelope` | `log_sequence_number` increments by 1; `prev_entry_hash == ComputeReceiptHash(previous receipt JSON)` |
| Chain scope | One chain per `LoggingKeyManager` instance (per-KAS-instance), spanning all rewrap operations — NOT per-KAO or per-request |
| Concurrent `AppendReceiptEnvelope` | Safe for concurrent use; sequence numbers are unique and gap-free under contention (mutex-protected) |
| Signature | ECDSA P-256 over SHA-256 of the canonical receipt JSON; DER-encoded, base64url in the envelope |
| Envelope | `ReceiptEnvelope{Receipt: base64url(receipt_json), Signature: base64url(der_sig)}`, copied field-for-field onto the typed proto message |
| Endpoint stamping | Every receipt carries the instance's `kasURL` and `platformEndpoint`; empty values are permitted and leave the corresponding JSON field `""` |
| Failure atomicity | A receipt that fails to marshal or sign does not advance `nextSeq`/`prevHash`, so the chain never contains a gap |
| `Decrypt` / `DeriveKey` | Delegate to `inner`; identical result and error to the wrapped manager (no behavior change) |
| `Decrypt`/`DeriveKey` with nil inner | Returns `ErrNoInnerManager` (log-host-only construction) |
| `GenerateECSessionKey` | Delegates to `inner`; NOT part of the receipt path (design decision 2) |
| Log backing | In-memory, mutex-protected slice (PoC scope; production requires a persistent append-only backend) |
| `VerifyChainContinuity` on empty slice | Returns nil (vacuously valid) |
| `HashBase64URL` / signing | Deterministic for identical input bytes |

## Error Contracts

| Error | When | Notes |
|-------|------|-------|
| `hashchain.ErrSignatureInvalid` | `VerifySignature` signature does not verify | Sentinel; `errors.Is`-matchable |
| `hashchain.ErrChainBroken` | `VerifyChainContinuity` finds a sequence gap or prev-hash mismatch | Sentinel |
| `trust.ErrNoInnerManager` | `Decrypt`/`DeriveKey`/`GenerateECSessionKey` called on a log-host-only `LoggingKeyManager` (nil inner) | Sentinel |
| `hashchain.ErrMalformed` | `VerifyReceipt` cannot decode the envelope or the receipt JSON | Sentinel |
| `hashchain.ErrPolicyMismatch` | `VerifyReceipt` finds an authentic receipt bound to a different policy | Sentinel |
| `hashchain.ErrKeyIDMismatch` | `VerifyReceipt` finds a receipt whose `kas_key_id` is not the thumbprint of the key that verified it | Sentinel |
| wrapped decode error | base64/JSON decode failure inside `VerifySignature` | Wrapped with context, NOT `ErrSignatureInvalid` |

## Dependencies

- `hashchain`: Go stdlib only (`crypto/ecdsa`, `crypto/elliptic`, `crypto/rand`, `crypto/sha256`, `crypto/x509`, `encoding/base64`, `encoding/json`, `errors`, `fmt`). **No** platform-internal imports — a hard invariant for cross-repo reuse, enforced at build time by `TestPackageImportsStdlibOnly` in `lib/hashchain/import_guard_test.go`.
- `LoggingKeyManager`: `lib/hashchain`, `service/trust` types (`KeyManager`, `KeyDetails`, `ProtectedKey`, `Encapsulator`), `service/logger`.
- Produces the schema defined by [[CONTRACT-D1-KAS-RECEIPT]].

## Cross-references

- **Composes with:** [[CONTRACT-D1-KAS-RECEIPT]] (output schema), [[CONTRACT-I1-VERIFY-KAS-RECEIPT]] (verifier).
- **Design decisions:** Context Brief DD2 (GenerateECSessionKey excluded), DD3 (signing key lifecycle), DD4 (schema + envelope).
- **Threat-model rationale:** technical memo question — "when does client-verifiable KAS behavior add security over server-side audit logs?"

## Future evolution

- **In-memory → persistent log.** The mutex-protected slice is PoC-only. Production requires an append-only Postgres table or dedicated log service; a major bump (2.0) is expected when the backing store becomes pluggable.
- **Signing key persistence.** PoC generates a fresh ECDSA key per KAS startup (DD3). Production requires persistent, rotatable key storage; rotation strategy is an open memo question.
- **Interception breadth.** In the non-preview (default StandardCrypto) path, `Decrypt`/`DeriveKey` are genuinely routed through the wrapper. In the key-management preview path (lazy multi-manager), the `LoggingKeyManager` is constructed as a log host and receipts are still produced from rewrap.go; full per-manager interception there is deferred.
- **Consistency witness (Component 3).** Optional external log/witness server is out of PoC scope; the hash chain here is the substrate it would attest.
- **Endpoint sourcing.** `platformEndpoint` comes from the server's configured public hostname; a deployment behind a proxy that rewrites the origin will stamp receipts with a URL clients cannot reach. Production needs an explicit configuration key rather than inference.

## Cross-repo promotion notes

- **Universal invariants (hashchain):** canonical JSON byte-for-byte determinism; SHA-256 + base64url (no padding) for all hashes; ECDSA P-256 / SHA-256 / DER signatures; `PrevEntryHash == ""` for the first entry; strictly monotonic sequence numbers.
- **Per-project customization:** the `Receipt` struct fields may be extended additively (append fields) but existing field names/tags/semantics MUST NOT change without a major bump, since verifiers depend on exact JSON bytes.
- **Specialization-contract naming:** adopters name their variant `CONTRACT-<ID>-<REPO>.{MAJOR}.{MINOR}`.
- **Candidate adopting repos:** Data Harbor (PoC 2).

## Implementing Files

- `lib/hashchain/hashchain.go` — hash-chain + ECDSA utilities
- `lib/hashchain/hashchain_test.go` — unit + continuity tests
- `service/trust/logging_key_manager.go` — wrapper + in-memory log
- `service/trust/logging_key_manager_test.go` — append/chain/concurrency tests
- `service/trust/receipt_e2e_test.go` — producer → wire → SDK verifier round trip
- `service/kas/kas.go` — signing key lifecycle, `kasURL`/`platformEndpoint` sourcing

## Test Requirements

- [x] `AppendReceiptEnvelope` first entry has seq 0 and empty prev hash
- [x] `AppendReceiptEnvelope` chain continuity across ≥3 entries verifies with `VerifyChainContinuity`
- [x] Tampering one field of a logged receipt breaks `VerifySignature`
- [x] `VerifyChainContinuity` detects a reordered / gapped chain (`ErrChainBroken`)
- [x] Concurrent `AppendReceiptEnvelope` yields unique, gap-free sequence numbers (`-race`)
- [x] `Decrypt`/`DeriveKey` delegate identically to a stub inner manager
- [x] `KeyThumbprint` is stable and matches independent recomputation
- [x] `hashchain` package imports only stdlib (build-failing `TestPackageImportsStdlibOnly`)
- [x] Emitted receipts carry the instance's `kas_url` and `platform_endpoint`
- [x] A receipt produced here verifies through the SDK off the typed proto field

## Change History

| Version | Date | Change | Migration |
|---------|------|--------|-----------|
| 1.0 | 2026-07-20 | Initial contract | — |
| 1.0 | 2026-07-22 | Add `DecisionIndeterminate` constant (additive; see [[CONTRACT-D1-KAS-RECEIPT]]) | none |
| 1.1 | 2026-07-29 | Realigns the contract with the implementation, which had drifted. Corrects the `Receipt` struct (was missing `kas_url`) and `NewLoggingKeyManager`'s signature (was documented with 4 params). Records: `platformEndpoint` as a new constructor parameter and receipt field; `AppendReceiptEnvelope`/`ReceiptEnvelope` replacing the string-returning `AppendReceipt` and its `Encode()` helper, both removed with the metadata carriage; `hashchain.VerifyReceipt` and the `ErrMalformed`/`ErrPolicyMismatch`/`ErrKeyIDMismatch` sentinels moved in from the SDK; and the stdlib-only invariant now enforced by a test rather than by review. | Callers of `AppendReceipt` switch to `AppendReceiptEnvelope` and read `.Receipt`/`.Signature` instead of a base64 string; `NewLoggingKeyManager` gains a `platformEndpoint` argument. No external consumers exist. |
