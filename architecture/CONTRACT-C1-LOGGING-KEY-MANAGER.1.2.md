# CONTRACT-github.com/opentdf/platform:C1-LOGGING-KEY-MANAGER.1.2

**Version:** 1.2
**Status:** active
**Owner:** KAS / Attestable PDP PoC (intern, Virtru Phase 2)
**Type:** Component
**Cross-repo Promotability:** Yes — the `hashchain` sub-component is designed for reuse by PoC 2 (Authenticated Change Log for Data Harbor), which lives in a separate repository and will vendor/copy the package rather than import it.
**Source:** Context Brief — PoC 1: Attestable PDP Implementation (design decisions 3 & 4)

## Why this exists

Virtru's KAS today makes rewrap (access) decisions and records them only in server-side audit logs. A client must *trust* that the server logged what it actually did. This component makes every rewrap decision **cryptographically attestable**: it maintains an append-only, hash-chained log of signed decision receipts (inspired by Certificate Transparency / RFC 9162) so that any client can later verify — without contacting KAS again — that a specific decision was made, in a specific order, by a specific KAS signing key. It composes with [[CONTRACT-D1-KAS-RECEIPT]] (the wire schema it produces) and [[CONTRACT-I1-VERIFY-KAS-RECEIPT]] (the client-side verifier that consumes its output).

The producing half lives in `lib/hashchain` as `Signer`, mirroring the verifying half (`VerifyReceipt`) that already lives there. Both are stdlib-only and transport-free: producing a receipt requires no KAS, no SDK, and no RPC, exactly as verifying one requires none. `service/trust.LoggingKeyManager` is the KAS-side wrapper that owns a `Signer` and binds it to the `trust.KeyManager` interception path.

## Who needs this

- **`service/kas/access/rewrap.go`** (PoC 1, this repo) — calls `AppendReceiptEnvelope` per key-access-object during `addResultsToResponse` to obtain the signed, chained receipt envelope set on the rewrap response.
- **`service/kas/kas.go`** (`NewRegistration`, PoC 1) — owns the ECDSA signing key lifecycle, constructs the `hashchain.Signer` from it, and hands that signer to the `LoggingKeyManager` that wraps the underlying `trust.KeyManager`.
- **`lib/hashchain.VerifyReceipt` / `VerifyEnvelope`** (PoC 1, indirectly) — verify the signature/hash produced here; see [[CONTRACT-I1-VERIFY-KAS-RECEIPT]].
- **Future Consumer — PoC 2 Data Harbor** (separate repo) — reuses the `hashchain` package (hash-chain + ECDSA sign/verify) for an Authenticated Change Log. Because `Signer` is part of that package, PoC 2 gets a working producer as well as a verifier and reimplements neither. The package MUST have zero dependencies on KAS/trust types.

## Scenarios (illustrative)

### Scenario 1 — Maya downloads a TDF and gets a receipt

Maya's client sends a rewrap request. KAS permits access, unwraps the DEK, and — per KAO — calls `AppendReceiptEnvelope(KAS_REWRAP, policyHash, entityID, "PERMIT")`. The `LoggingKeyManager` delegates to its `hashchain.Signer`, which reserves the next sequence number, links `prev_entry_hash` to the previous log entry, stamps the receipt with its `kas_url`, `platform_endpoint`, and its own derived `kas_key_id`, signs the receipt JSON with the KAS ECDSA P-256 key, appends it to the in-memory log, and returns the structured envelope. rewrap.go sets it on `KeyAccessRewrapResult.receipt_envelope`. Maya's SDK later verifies it offline.

### Scenario 2 — receipt generation fails, rewrap still succeeds (failure path)

The signing step returns an error (e.g. malformed key). `AppendReceiptEnvelope` returns a non-nil error and a zero envelope, and the chain does not advance (no gap). rewrap.go logs a warning and produces the response **without** a receipt rather than failing the rewrap. Maya still gets her key material; only the attestation is absent. This preserves the "receipt is additive only" constraint.

### Scenario 3 — PoC 2 reuses the chain (cross-repo)

A Data Harbor engineer copies `lib/hashchain` into the Data Harbor repo. Because the package imports only the Go stdlib (`crypto/ecdsa`, `crypto/sha256`, `encoding/*`, `slices`, `sync`, `time`), it compiles unchanged and drives an append-only change log with the same continuity guarantees. Both halves travel: `Signer` produces entries and `VerifyEnvelope` checks them, so nothing about the chain state, the canonical encoding, or the key-id binding has to be reimplemented on the far side.

### Scenario 4 — signing and verifying without a KAS (ergonomics)

An engineer wants to exercise the attestation round trip outside the platform — a test, a demo, a separate service. They construct a `Signer` over a P-256 key and call `SignPolicyBody`, then `VerifyEnvelope` on the result. No rewrap RPC, no `trust.KeyManager`, no SDK, no proto: the producing and verifying surfaces are symmetric, take plain strings and keys, and do no I/O. This is the same code path KAS uses; the only thing KAS adds is who calls it and where the key comes from.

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

// --- Producing surface: the symmetric counterpart to VerifyReceipt ---

// Envelope is the two-field wire form of a signed receipt — the same pair
// carried by the typed proto kas.KASReceiptEnvelope. Producing one is the
// Signer's job; the base64url encoding of the receipt JSON is done for the
// caller, which is the step a hand-rolled signer gets wrong (SignReceipt takes
// RAW canonical JSON, the envelope carries base64url of those same bytes).
type Envelope struct {
    Receipt   string `json:"receipt"`   // base64url(canonical receipt JSON)
    Signature string `json:"signature"` // base64url(DER ECDSA signature)
}

// Signer owns one signing key and one append-only hash chain. It is the sole
// supported way to produce receipts: the chain state (sequence number, previous
// entry hash) and the log are held together under a single mutex, so they can
// never advance out of step.
type Signer struct { /* unexported: mu, priv, keyID, kasURL, platformEndpoint, nextSeq, prevHash, log */ }

// NewSigner builds a Signer over priv, stamping every receipt with kasURL and
// platformEndpoint (either may be empty when unknown).
//
// The key id is DERIVED from priv via KeyThumbprint, never supplied by the
// caller. This is a security invariant, not an ergonomic one: a receipt whose
// kas_key_id is not the thumbprint of the key that signed it is rejected with
// ErrKeyIDMismatch, and deriving it here makes that state unreachable through
// this producer.
//
// Returns an error on a nil key or a thumbprint failure.
func NewSigner(priv *ecdsa.PrivateKey, kasURL, platformEndpoint string) (*Signer, error)

// KeyID returns the derived thumbprint this Signer stamps on every receipt. It
// equals KeyThumbprint(&priv.PublicKey) and the `kid` published in the
// well-known document.
func (s *Signer) KeyID() string

// Sign builds the next chained receipt, signs it, appends it to the log, and
// returns the envelope alongside the Receipt that was signed. tdfPolicyHash is
// pre-hashed — the form the KAS rewrap handler already holds.
func (s *Signer) Sign(operationType, tdfPolicyHash, entityID, decision string) (Envelope, Receipt, error)

// SignPolicyBody is Sign over HashBase64URL(tdfPolicyBody). It takes the policy
// body rather than its hash, making it symmetric with VerifyReceipt/
// VerifyEnvelope, which also take the body.
func (s *Signer) SignPolicyBody(operationType string, tdfPolicyBody []byte, entityID, decision string) (Envelope, Receipt, error)

// Entries returns a defensive copy of the chain, in order.
func (s *Signer) Entries() []Receipt

// VerifyEnvelope is VerifyReceipt over an Envelope's two fields — the direct
// counterpart to Sign, with the identical error taxonomy. Owned by
// CONTRACT-I1-VERIFY-KAS-RECEIPT.
func VerifyEnvelope(env Envelope, tdfPolicyBody string, pub *ecdsa.PublicKey) (*Receipt, error)
```

The round trip this defines, using nothing but this package:

```go
signer, _ := hashchain.NewSigner(priv, kasURL, platformEndpoint)
env, _, _ := signer.SignPolicyBody(hashchain.OperationKASRewrap, policyBody, entityID, hashchain.DecisionPermit)
receipt, err := hashchain.VerifyEnvelope(env, string(policyBody), &priv.PublicKey)
```

```go
// Package github.com/opentdf/platform/service/trust
// LoggingKeyManager binds a hashchain.Signer to the trust.KeyManager
// interception path. It owns no chain state of its own: the signer holds the
// key, the sequence number, the previous-entry hash, and the log.
type LoggingKeyManager struct { /* unexported: inner, signer, logger */ }

// ReceiptEnvelope is a type ALIAS for hashchain.Envelope, not a distinct type,
// following the precedent of sdk.KASReceipt = hashchain.Receipt. One definition
// serves the producer, the wrapper, and the wire; assignment between the two
// names needs no conversion.
type ReceiptEnvelope = hashchain.Envelope

// NewLoggingKeyManager wraps inner and produces receipts through signer.
//
// signer may be nil, which disables receipts without disabling the manager:
// Decrypt/DeriveKey still delegate, and AppendReceiptEnvelope returns an error.
// This is the degradation path taken when no signing key is available at
// startup. The kasURL/platformEndpoint/signingKeyID parameters this constructor
// used to take now belong to the signer.
func NewLoggingKeyManager(inner KeyManager, signer *hashchain.Signer, l *logger.Logger) *LoggingKeyManager

// KeyManager methods — Decrypt and DeriveKey are the intercepted rewrap-path
// operations; both delegate to inner after recording a debug trace.
func (m *LoggingKeyManager) Name() string
func (m *LoggingKeyManager) Decrypt(ctx context.Context, key KeyDetails, ciphertext, ephemeralPublicKey []byte) (ProtectedKey, error)
func (m *LoggingKeyManager) DeriveKey(ctx context.Context, key KeyDetails, ephemeralPublicKeyBytes []byte, curve elliptic.Curve) (ProtectedKey, error)
func (m *LoggingKeyManager) GenerateECSessionKey(ctx context.Context, ephemeralPublicKey string) (Encapsulator, error)
func (m *LoggingKeyManager) Close()

// AppendReceiptEnvelope delegates to Signer.Sign, emits a debug trace, and
// returns the structured envelope the rewrap handler sets on the typed proto
// response field. Signature and semantics are unchanged from 1.1. Returns an
// error when the manager has no signer. See CONTRACT-D1-KAS-RECEIPT for the
// receipt shape.
func (m *LoggingKeyManager) AppendReceiptEnvelope(operationType, tdfPolicyHash, entityID, decision string) (ReceiptEnvelope, error)

// Entries delegates to Signer.Entries (a defensive copy, for
// tests/inspection); nil when the manager has no signer.
func (m *LoggingKeyManager) Entries() []hashchain.Receipt
```

## Behavioral Contracts

| Behavior | Specification |
|----------|--------------|
| First `Sign` / `AppendReceiptEnvelope` | `log_sequence_number == 0`, `prev_entry_hash == ""` |
| Subsequent `Sign` / `AppendReceiptEnvelope` | `log_sequence_number` increments by 1; `prev_entry_hash == ComputeReceiptHash(previous receipt JSON)` |
| **Key id derivation** | `NewSigner` derives `kas_key_id` from the signing key via `KeyThumbprint`; it is never a parameter. Every receipt a `Signer` emits therefore declares the thumbprint of the key that signed it, making `ErrKeyIDMismatch` unreachable through this producer by construction |
| Chain scope | One chain per `Signer`, spanning all operations — NOT per-KAO or per-request. A `LoggingKeyManager` has exactly the chain of the signer it was given; two `Signer`s over the same key are two independent chains, and interleaving them is not one log |
| Concurrent `Sign` / `AppendReceiptEnvelope` | Safe for concurrent use; sequence numbers are unique and gap-free under contention (one mutex covers key, chain state, and log together) |
| Signature | ECDSA P-256 over SHA-256 of the canonical receipt JSON; DER-encoded, base64url in the envelope |
| Envelope | `Envelope{Receipt: base64url(receipt_json), Signature: base64url(der_sig)}`, copied field-for-field onto the typed proto message. The base64url encoding of the receipt is performed by `Sign`, not by the caller |
| `Sign` return | Returns the `Receipt` alongside the `Envelope` — the signed record is the caller's business, and it is what the verifying side returns too |
| `SignPolicyBody` equivalence | Exactly `Sign(op, HashBase64URL(body), entity, decision)`; the convenience form and the primitive MUST NOT diverge |
| Endpoint stamping | Every receipt carries the signer's `kasURL` and `platformEndpoint`; empty values are permitted and leave the corresponding JSON field `""` |
| Failure atomicity | A receipt that fails to marshal or sign does not advance `nextSeq`/`prevHash` and is not appended to the log, so the chain never contains a gap |
| `Entries` | Defensive copy; mutating the returned slice cannot corrupt the log |
| Nil signer | `NewLoggingKeyManager(inner, nil, l)` is legal and disables receipts only: `Decrypt`/`DeriveKey` still delegate to `inner`, `AppendReceiptEnvelope` errors, `Entries` returns nil |
| `Decrypt` / `DeriveKey` | Delegate to `inner`; identical result and error to the wrapped manager (no behavior change) |
| `Decrypt`/`DeriveKey` with nil inner | Returns `ErrNoInnerManager` (log-host-only construction) |
| `GenerateECSessionKey` | Delegates to `inner`; NOT part of the receipt path (design decision 2) |
| Log backing | In-memory, mutex-protected slice (PoC scope; production requires a persistent append-only backend) |
| `VerifyChainContinuity` on empty slice | Returns nil (vacuously valid) |
| `VerifyEnvelope` | Exactly `VerifyReceipt(env.Receipt, env.Signature, ...)`, including the error taxonomy |
| `HashBase64URL` / signing | Deterministic for identical input bytes |

## Error Contracts

| Error | When | Notes |
|-------|------|-------|
| `hashchain.ErrSignatureInvalid` | `VerifySignature` signature does not verify | Sentinel; `errors.Is`-matchable |
| `hashchain.ErrChainBroken` | `VerifyChainContinuity` finds a sequence gap or prev-hash mismatch | Sentinel |
| `trust.ErrNoInnerManager` | `Decrypt`/`DeriveKey`/`GenerateECSessionKey` called on a log-host-only `LoggingKeyManager` (nil inner) | Sentinel |
| `"hashchain: nil signing key"` | `NewSigner` called with a nil private key | Plain error, not a sentinel — a construction-time programming error, not a runtime condition to branch on |
| `"hashchain: derive key id: …"` | `NewSigner` cannot compute the thumbprint of the key's public half | Wrapped with context |
| `"trust: logging key manager has no signing key"` | `AppendReceiptEnvelope` on a manager built with a nil signer | Plain error; rewrap.go treats it as "no receipt", not as a rewrap failure (Scenario 2) |
| `hashchain.ErrMalformed` | `VerifyReceipt` cannot decode the envelope or the receipt JSON | Sentinel |
| `hashchain.ErrPolicyMismatch` | `VerifyReceipt` finds an authentic receipt bound to a different policy | Sentinel |
| `hashchain.ErrKeyIDMismatch` | `VerifyReceipt` finds a receipt whose `kas_key_id` is not the thumbprint of the key that verified it | Sentinel |
| wrapped decode error | base64/JSON decode failure inside `VerifySignature` | Wrapped with context, NOT `ErrSignatureInvalid` |

## Dependencies

- `hashchain`: Go stdlib only (`crypto/ecdsa`, `crypto/rand`, `crypto/sha256`, `crypto/x509`, `encoding/base64`, `encoding/json`, `errors`, `fmt`, `slices`, `sync`, `time`). **No** platform-internal imports — a hard invariant for cross-repo reuse, enforced at build time by `TestPackageImportsStdlibOnly` in `lib/hashchain/import_guard_test.go`. Adding the producing surface added `slices`, `sync`, and `time`, all stdlib; the invariant is unchanged.
- `LoggingKeyManager`: `lib/hashchain`, `service/trust` types (`KeyManager`, `KeyDetails`, `ProtectedKey`, `Encapsulator`), `service/logger`. It no longer imports `crypto/ecdsa`, `encoding/base64`, `slices`, `sync`, or `time` — all of that moved into `Signer`.
- Produces the schema defined by [[CONTRACT-D1-KAS-RECEIPT]].

## Cross-references

- **Composes with:** [[CONTRACT-D1-KAS-RECEIPT]] (output schema), [[CONTRACT-I1-VERIFY-KAS-RECEIPT]] (verifier).
- **Design decisions:** Context Brief DD2 (GenerateECSessionKey excluded), DD3 (signing key lifecycle), DD4 (schema + envelope).
- **Threat-model rationale:** technical memo question — "when does client-verifiable KAS behavior add security over server-side audit logs?"

## Future evolution

- **In-memory → persistent log.** The mutex-protected slice inside `Signer` is PoC-only. Production requires an append-only Postgres table or dedicated log service; a major bump (2.0) is expected when the backing store becomes pluggable. `Signer` is the seam for that change — it already owns the chain state and the log as one unit, so a pluggable store swaps out behind its existing method set rather than rippling into `LoggingKeyManager` or KAS.
- **Signing key persistence.** PoC generates a fresh ECDSA key per KAS startup (DD3). Production requires persistent, rotatable key storage; rotation strategy is an open memo question. Note that `Signer` binds one key to one chain for its lifetime, so rotation means a new `Signer` and therefore a new chain — reconciling rotation with chain continuity is part of that open question, not something the current shape answers.
- **Signing arbitrary payloads.** Deliberately out of scope. `Signer` produces *decision* attestations; the fields that make a receipt attestable (entity, policy, decision, ordered chain position) have no meaning for opaque bytes, and a general sign-anything-with-the-KAS-key surface would be a signing oracle. PoC 2 reuses the receipt shape via `operation_type` (DD5) rather than a generic signer.
- **Interception breadth.** In the non-preview (default StandardCrypto) path, `Decrypt`/`DeriveKey` are genuinely routed through the wrapper. In the key-management preview path (lazy multi-manager), the `LoggingKeyManager` is constructed as a log host and receipts are still produced from rewrap.go; full per-manager interception there is deferred.
- **Consistency witness (Component 3).** Optional external log/witness server is out of PoC scope; the hash chain here is the substrate it would attest.
- **Endpoint sourcing.** `platformEndpoint` comes from the server's configured public hostname; a deployment behind a proxy that rewrites the origin will stamp receipts with a URL clients cannot reach. Production needs an explicit configuration key rather than inference.

## Cross-repo promotion notes

- **Universal invariants (hashchain):** canonical JSON byte-for-byte determinism; SHA-256 + base64url (no padding) for all hashes; ECDSA P-256 / SHA-256 / DER signatures; `PrevEntryHash == ""` for the first entry; strictly monotonic sequence numbers.
- **Per-project customization:** the `Receipt` struct fields may be extended additively (append fields) but existing field names/tags/semantics MUST NOT change without a major bump, since verifiers depend on exact JSON bytes.
- **Specialization-contract naming:** adopters name their variant `CONTRACT-<ID>-<REPO>.{MAJOR}.{MINOR}`.
- **Candidate adopting repos:** Data Harbor (PoC 2).

## Implementing Files

- `lib/hashchain/hashchain.go` — hash-chain + ECDSA primitives
- `lib/hashchain/hashchain_test.go` — unit + continuity tests
- `lib/hashchain/signer.go` — `Signer`, `Envelope`, `VerifyEnvelope`
- `lib/hashchain/signer_test.go` — round-trip / derivation / chain / concurrency tests
- `lib/hashchain/example_test.go` — runnable godoc examples for the sign→verify round trip
- `lib/hashchain/import_guard_test.go` — build-time stdlib-only enforcement
- `lib/hashchain/README.md` — package overview, the sign/verify pair, PoC-scope caveats
- `service/trust/logging_key_manager.go` — `trust.KeyManager` wrapper over a `Signer`
- `service/trust/logging_key_manager_test.go` — append/chain/concurrency/nil-signer tests
- `service/trust/receipt_e2e_test.go` — producer → wire → SDK verifier round trip
- `service/kas/kas.go` — signing key lifecycle, `Signer` construction, `kasURL`/`platformEndpoint` sourcing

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
- [x] `Signer.Sign` → `VerifyEnvelope` round-trips with no transport, SDK, or rewrap in between
- [x] `Signer.KeyID()` and every emitted `kas_key_id` equal `KeyThumbprint(&priv.PublicKey)`
- [x] `NewSigner(nil, …)` returns an error
- [x] `SignPolicyBody(body)` produces the same `tdf_policy_hash` as `Sign(HashBase64URL(body))`
- [x] A signer's `Entries()` pass `VerifyChainContinuity` *and* each entry re-verifies under the signing key (continuity alone is not authenticity)
- [x] `Entries()` is a defensive copy — mutating it does not corrupt the log
- [x] Concurrent `Signer.Sign` yields unique, gap-free sequence numbers (`-race`)
- [x] Two `Signer`s over the same key start independent chains
- [x] `VerifyEnvelope` reproduces `ErrPolicyMismatch` and `ErrSignatureInvalid` for the respective failures
- [x] A `DENY` receipt verifies (verification attests authenticity, not permission)
- [x] A nil signer leaves `Decrypt`/`DeriveKey` delegating while `AppendReceiptEnvelope` errors
- [x] The godoc examples compile and produce their declared output

## Change History

| Version | Date | Change | Migration |
|---------|------|--------|-----------|
| 1.0 | 2026-07-20 | Initial contract | — |
| 1.0 | 2026-07-22 | Add `DecisionIndeterminate` constant (additive; see [[CONTRACT-D1-KAS-RECEIPT]]) | none |
| 1.1 | 2026-07-29 | Realigns the contract with the implementation, which had drifted. Corrects the `Receipt` struct (was missing `kas_url`) and `NewLoggingKeyManager`'s signature (was documented with 4 params). Records: `platformEndpoint` as a new constructor parameter and receipt field; `AppendReceiptEnvelope`/`ReceiptEnvelope` replacing the string-returning `AppendReceipt` and its `Encode()` helper, both removed with the metadata carriage; `hashchain.VerifyReceipt` and the `ErrMalformed`/`ErrPolicyMismatch`/`ErrKeyIDMismatch` sentinels moved in from the SDK; and the stdlib-only invariant now enforced by a test rather than by review. | Callers of `AppendReceipt` switch to `AppendReceiptEnvelope` and read `.Receipt`/`.Signature` instead of a base64 string; `NewLoggingKeyManager` gains a `platformEndpoint` argument. No external consumers exist. |
| 1.2 | 2026-07-30 | **Breaking, PoC-internal.** Adds the producing surface to `lib/hashchain` so signing is as self-contained as verifying already was — a reviewer asked for a "sign data / verify data" pair that does not require driving a rewrap RPC by hand. Adds `Signer` (owns the key, chain state, and log), `Envelope`, and `VerifyEnvelope`. `LoggingKeyManager` becomes a thin wrapper: it drops `signingKey`, `signingKeyID`, `kasURL`, `platformEndpoint`, `mu`, `log`, `nextSeq`, and `prevHash` in favor of a single `*hashchain.Signer`, `NewLoggingKeyManager` goes from six parameters to three, and `ReceiptEnvelope` becomes a type alias for `hashchain.Envelope`. New invariant: `NewSigner` derives `kas_key_id` from the signing key rather than accepting it, so a `Signer`'s receipts can never misdeclare their key and `ErrKeyIDMismatch` is unreachable through this producer. Also removes the write-only `Provider.ReceiptSigningKey` / `ReceiptSigningKeyID` fields, which had no readers. **[[CONTRACT-D1-KAS-RECEIPT]] is unchanged** — the wire schema, field order, and JSON tags are untouched, so every previously produced signature remains valid and no verifier needs to change. | Callers of `NewLoggingKeyManager` build a `hashchain.Signer` first and pass it in place of the key/kid/URL arguments; `NewSigner` derives the kid, so stop passing one. `ReceiptEnvelope` being an alias means field reads (`.Receipt`/`.Signature`) and assignment across the two names need no change. No external consumers exist. |
