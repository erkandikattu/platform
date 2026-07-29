# CONTRACT-github.com/opentdf/platform:I1-VERIFY-KAS-RECEIPT.1.0

**Version:** 1.0
**Status:** active
**Owner:** OpenTDF Go SDK / Attestable PDP PoC (intern, Virtru Phase 2)
**Type:** Interface
**Cross-repo Promotability:** No — this is a Go SDK API. The *algorithm* it implements is shared (see [[CONTRACT-D1-KAS-RECEIPT]]); the function surface is SDK-specific.
**Source:** Context Brief — PoC 1: Attestable PDP Implementation (Test Plan, tests 1–3)

## Why this exists

The whole point of the PoC is that a client can verify a KAS decision **offline** — without calling KAS again. This contract defines the public SDK function that does exactly that: given the receipt envelope from a rewrap response, the TDF policy body the client already holds, and the KAS signing public key (fetched from `.well-known`), it returns `nil` iff the receipt is authentic and bound to that policy. It consumes what [[CONTRACT-C1-LOGGING-KEY-MANAGER]] produces in the shape of [[CONTRACT-D1-KAS-RECEIPT]]. It imports the shared verification primitives from the stdlib-only `lib/hashchain` module (`HashBase64URL`, `VerifySignature`, and the `Receipt` type) rather than reimplementing them, so the SDK and the KAS server share one definition of the hashing/signature core. The SDK still owns the envelope decoding, the policy-hash binding, and its own error sentinels.

## Who needs this

- **SDK consumers / application developers** — call `VerifyKASReceipt` after a rewrap to gain client-side assurance of the decision.
- **PoC 1 tests** — happy-path, tamper-detection, and policy-mismatch tests target this function directly.
- **Future Consumer — Data Harbor frontend/backend (PoC 2)** — an open memo question is *where* verification belongs; this function is the reference implementation of the check.

## Scenarios (illustrative)

### Scenario 1 — valid receipt verifies (happy path)

Maya's client extracts `X-KAS-Receipt`, fetches the KAS public key, and calls `VerifyKASReceipt(value, policyBody, pubKey)`. Signature verifies and the recomputed policy hash matches; the call returns `nil`. Maya now has cryptographic proof of the decision.

### Scenario 2 — tampered receipt (negative)

An attacker flips a byte in the receipt (or the signature) in transit. `VerifyKASReceipt` returns an error satisfying `errors.Is(err, ErrReceiptSignatureInvalid)`.

### Scenario 3 — wrong policy (negative)

The caller passes a different TDF policy body than the one the decision was about. The signature is valid, but the recomputed `tdf_policy_hash` differs; the function returns an error satisfying `errors.Is(err, ErrReceiptPolicyMismatch)`.

### Scenario 4 — verification without plumbing (ergonomics)

Maya does not want to hand-roll the extract/fetch/verify loop for every key access object. She fetches the key once with `FetchKASReceiptKey(endpoint)` and constructs her SDK with `sdk.WithReceiptVerification(key)`. From then on every `LoadTDF`/`Read` and every `BulkDecrypt` verifies each receipt automatically before any key material is unwrapped — she writes no verification code at all. A tampered receipt makes the decrypt itself fail.

### Scenario 5 — older KAS with no receipts (backward compat)

Maya points the same verifying SDK at a KAS that predates receipt support. Rewrap results carry no envelope, so there is nothing to verify and nothing to attack; verification is skipped per key access object and the decrypt succeeds unchanged. A missing receipt is not treated as a failed receipt.

## Interfaces

```go
// Package github.com/opentdf/platform/sdk

// VerifyKASReceipt verifies a KAS decision receipt offline.
//
//   receiptMetadataValue — the string stored under the "X-KAS-Receipt" metadata
//                          key of a KeyAccessRewrapResult (base64(JSON envelope)).
//   tdfPolicyBody        — the policy body the client holds (same bytes KAS
//                          hashed: the base64 policy string from the KAO).
//   kasPublicKey         — the KAS receipt signing public key (ECDSA P-256),
//                          typically fetched from GET /.well-known/opentdf-configuration.
//
// Returns nil iff the signature is authentic AND the receipt's tdf_policy_hash
// matches SHA-256(tdfPolicyBody). Otherwise returns a typed error (see below).
// It also returns the parsed receipt so callers can inspect decision/sequence.
func VerifyKASReceipt(receiptMetadataValue, tdfPolicyBody string, kasPublicKey *ecdsa.PublicKey) (*KASReceipt, error)

// KASReceipt is the schema in CONTRACT-D1-KAS-RECEIPT. It is a type alias for
// the canonical hashchain.Receipt so the SDK and KAS server share one definition
// (the field set/tags below are defined there).
type KASReceipt = hashchain.Receipt // hashchain.Receipt fields:
//    OperationType     string `json:"operation_type"`
//    TDFPolicyHash     string `json:"tdf_policy_hash"`
//    EntityID          string `json:"entity_id"`
//    Decision          string `json:"decision"`
//    Timestamp         string `json:"timestamp"`
//    LogSequenceNumber uint64 `json:"log_sequence_number"`
//    PrevEntryHash     string `json:"prev_entry_hash"`
//    KASKeyID          string `json:"kas_key_id"`
//    KASURL            string `json:"kas_url"` // issuing KAS endpoint; may be empty

// VerifyRewrapReceipt verifies the receipt attached to one rewrap result,
// regardless of which carriage KAS used. It prefers the typed
// KeyAccessRewrapResult.receipt_envelope proto field and falls back to the
// legacy "X-KAS-Receipt" metadata entry. Returns ErrReceiptMissing when the
// result carries neither. Still offline — it performs no I/O.
func VerifyRewrapReceipt(result *kas.KeyAccessRewrapResult, tdfPolicyBody string, kasPublicKey *ecdsa.PublicKey) (*KASReceipt, error)

// --- Ergonomics layer (the only part of this contract that does I/O) ---

// FetchKASReceiptKey fetches the KAS receipt signing key published under the
// "kas" namespace of GET {platformEndpoint}/.well-known/opentdf-configuration
// (see CONTRACT-C1-LOGGING-KEY-MANAGER), and returns the parsed ECDSA P-256
// public key together with its key id.
//
// The document shape it reads:
//   {"kas": {"receipt_signing_key": {"kid": "...", "alg": "ES256",
//                                    "public_key_pem": "-----BEGIN PUBLIC KEY-----..."}}}
//
// Returns ErrReceiptKeyNotFound when the platform publishes no receipt signing
// key, which lets a caller distinguish "this KAS does not do receipts" from a
// transport failure.
func FetchKASReceiptKey(platformEndpoint string) (*ecdsa.PublicKey, string, error)

// WithReceiptVerification enables automatic receipt verification on the decrypt
// path for every TDF read through this SDK, including BulkDecrypt. It follows
// the standard SDK functional-option shape. Omitting it leaves the decrypt flow
// byte-for-byte unchanged.
func WithReceiptVerification(kasPublicKey *ecdsa.PublicKey) Option
```

## Behavioral Contracts

| Behavior | Specification |
|----------|--------------|
| Valid receipt + matching policy | Returns `(*KASReceipt, nil)` |
| Signature mismatch (tamper) | Returns `ErrReceiptSignatureInvalid`; receipt MAY be returned for diagnostics but error is non-nil |
| Policy hash mismatch | Returns `ErrReceiptPolicyMismatch` (only after signature verifies) |
| Malformed envelope / receipt (bad base64, bad JSON) | Returns `ErrReceiptMalformed` (wrapped with detail) |
| Verification order | Signature is verified **before** policy comparison, so a tampered receipt reports tamper, not policy mismatch |
| No network | Pure/offline; performs no I/O |
| Hash/sig algorithms | SHA-256, base64url(no pad); ECDSA P-256 DER — must match [[CONTRACT-D1-KAS-RECEIPT]] exactly |
| Determinism | Same inputs → same result |
| Carriage preference (`VerifyRewrapReceipt`) | Typed `receipt_envelope` field wins; legacy `X-KAS-Receipt` metadata is the fallback; neither → `ErrReceiptMissing` |
| Option is opt-in | Without `WithReceiptVerification` the verification key is nil and the decrypt path short-circuits before touching any receipt — no behavior change, no added latency |
| Verification precedes unwrap | The check runs on the rewrap response before any wrapped key is decrypted, so unverified key material is never used |
| Fail closed | A receipt that fails verification fails the entire decrypt, not just that key access object. A caller who opted in gets no data rather than unverified data |
| Missing receipt is not a failure | `ErrReceiptMissing` is skipped per key access object, so a KAS that never claimed receipt support still decrypts |
| Error attribution | Decrypt-path failures wrap the underlying sentinel with `%w` and name the failing key access object id and policy id |
| Policy binding source | Each result is checked against the policy body of *its own* request (matched by policy id), so a receipt authentic for one TDF cannot satisfy another in a bulk decrypt |
| Scope | Configured at the SDK level only; there is deliberately no per-read `TDFReaderOption` override |
| `FetchKASReceiptKey` I/O | Bounded timeout, capped response body, TLS 1.2 minimum, `https` assumed when the endpoint has no scheme; non-ECDSA keys are rejected |

## Error Contracts

| Error | When | Match |
|-------|------|-------|
| `ErrReceiptMalformed` | Envelope/receipt fails base64 or JSON decode; also a well-known key that is not parseable ECDSA PKIX PEM | `errors.Is(err, ErrReceiptMalformed)` |
| `ErrReceiptSignatureInvalid` | ECDSA signature does not verify over the receipt bytes | `errors.Is(err, ErrReceiptSignatureInvalid)` |
| `ErrReceiptPolicyMismatch` | `tdf_policy_hash` ≠ `base64url(SHA-256(tdfPolicyBody))` | `errors.Is(err, ErrReceiptPolicyMismatch)` |
| `ErrReceiptMissing` | A rewrap result carries no receipt in either carriage | `errors.Is(err, ErrReceiptMissing)` |
| `ErrReceiptKeyNotFound` | Well-known configuration publishes no `kas.receipt_signing_key` | `errors.Is(err, ErrReceiptKeyNotFound)` |

All are exported sentinels for `errors.Is`, and survive the wrapping the decrypt path applies.

## Dependencies

- Go stdlib (`crypto/ecdsa`, `encoding/base64`, `encoding/json`, `errors`, `fmt`) plus the `github.com/opentdf/platform/lib/hashchain` module, which is itself stdlib-only.
- Consumes the schema in [[CONTRACT-D1-KAS-RECEIPT]] and the signature produced by [[CONTRACT-C1-LOGGING-KEY-MANAGER]].
- Imports `lib/hashchain` for the shared verification core (`HashBase64URL`, `VerifySignature`, `Receipt`) instead of reimplementing it. Maps `hashchain.ErrSignatureInvalid` onto the SDK's exported `ErrReceiptSignatureInvalid`, and any signature-decode failure onto `ErrReceiptMalformed`, so the SDK's error contract is unchanged.

## Cross-references

- **Produced by:** [[CONTRACT-C1-LOGGING-KEY-MANAGER]] in the shape of [[CONTRACT-D1-KAS-RECEIPT]].
- **Design decisions:** DD4 (envelope), DD3 (key id / well-known publication).
- **Test plan:** Context Brief tests 1 (happy), 2 (tamper), 3 (policy mismatch), 4 (backward compat — asserts a metadata-ignoring client is unaffected; does not call this function).

## Future evolution

- **Chain verification.** This function verifies a single receipt. Verifying continuity across a set of receipts (`VerifyChainContinuity`) is a natural follow-on for a client that has collected multiple receipts.
- **Key fetch helper.** ~~A convenience that fetches/parses the well-known key could be added~~ — delivered as `FetchKASReceiptKey`. The verification core in `sdk/verify_kas_receipt.go` stays pure and offline; all I/O lives in `sdk/receipt_verification.go`.
- **Key rotation / kid selection.** `FetchKASReceiptKey` returns a single current key and its kid. A client holding receipts signed under a rotated key will need a kid→key map; the receipt already carries `kas_key_id` to support this.
- **Automatic key fetch in `New()`.** The option takes an explicit key rather than fetching one implicitly, to keep the decision to trust a key in the caller's hands. A `WithReceiptVerificationFromWellKnown()` variant is possible later.
- **Surfacing the verified receipt.** Verification currently discards the parsed receipt on the decrypt path. Exposing it on the reader (decision, sequence number, KAS url) would let callers log or persist the proof.
- **Placement (Data Harbor).** Whether verification runs frontend vs backend in PoC 2 is an open memo question; the function itself is transport/host agnostic.

## Implementing Files

- `sdk/verify_kas_receipt.go` — `VerifyKASReceipt`, `VerifyRewrapReceipt`, `KASReceipt`, sentinel errors (pure, no I/O)
- `sdk/verify_kas_receipt_test.go` — happy / tamper / policy-mismatch tests
- `sdk/receipt_verification.go` — `FetchKASReceiptKey`, `WithReceiptVerification`, `ErrReceiptKeyNotFound`
- `sdk/receipt_verification_test.go` — decrypt-seam and well-known fetch tests
- `sdk/kas_client.go` — `(*KASClient).verifyRewrapReceipts`, called from `unwrap` before the EC/RSA response handlers
- `sdk/options.go`, `sdk/tdf_config.go`, `sdk/tdf.go`, `sdk/bulk.go` — plumb the key from SDK config to `KASClient` on both the single-read and bulk paths
- `sdk/tdf_test.go` — `Test_ReceiptVerification_EndToEnd`, a full encrypt→decrypt round trip against a receipt-signing fake KAS

## Test Requirements

- [x] Happy path returns nil for a receipt produced by the KAS path
- [x] Tampering any receipt field or the signature yields `ErrReceiptSignatureInvalid`
- [x] A different policy body yields `ErrReceiptPolicyMismatch`
- [x] Malformed input yields `ErrReceiptMalformed` (not a panic)
- [x] Signature checked before policy (tampered+wrong-policy reports tamper)
- [x] Both carriages verify identically (typed `receipt_envelope` field and legacy metadata)
- [x] Decrypt with verification enabled and a valid receipt succeeds
- [x] Decrypt with verification enabled and a tampered receipt fails with `ErrReceiptSignatureInvalid`
- [x] Decrypt with verification enabled and no receipt in the response succeeds silently
- [x] Decrypt without the option is unchanged, even against a receipt that would fail
- [x] One bad key access object fails the unwrap even when its siblings verify, and the error names it
- [x] A multi-policy (bulk) response binds each result to its own policy body
- [x] `FetchKASReceiptKey` round-trips a published key (returned kid equals its `hashchain.KeyThumbprint`), and yields `ErrReceiptKeyNotFound` / `ErrReceiptMalformed` / a transport error for the respective failures

## Change History

| Version | Date | Change | Migration |
|---------|------|--------|-----------|
| 1.0 | 2026-07-20 | Initial contract | — |
| 1.0 | 2026-07-28 | Implementation now imports the shared `lib/hashchain` module (moved out of `service/internal/`) instead of reimplementing the verification core; `KASReceipt` is a type alias for `hashchain.Receipt`. Public function signature, error sentinels, and behavior unchanged. | None — source-compatible |
| 1.0 | 2026-07-29 | Added the ergonomics layer: `FetchKASReceiptKey`, the `WithReceiptVerification` SDK option, and automatic fail-closed verification on the decrypt path (single read and bulk). Documented `VerifyRewrapReceipt`, `ErrReceiptMissing`, and `ErrReceiptKeyNotFound`. `VerifyKASReceipt` and the existing sentinels are untouched, and the decrypt flow is unchanged when the option is not used. | None — purely additive |
