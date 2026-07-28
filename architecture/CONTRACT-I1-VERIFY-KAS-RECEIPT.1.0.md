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

## Error Contracts

| Error | When | Match |
|-------|------|-------|
| `ErrReceiptMalformed` | Envelope/receipt fails base64 or JSON decode | `errors.Is(err, ErrReceiptMalformed)` |
| `ErrReceiptSignatureInvalid` | ECDSA signature does not verify over the receipt bytes | `errors.Is(err, ErrReceiptSignatureInvalid)` |
| `ErrReceiptPolicyMismatch` | `tdf_policy_hash` ≠ `base64url(SHA-256(tdfPolicyBody))` | `errors.Is(err, ErrReceiptPolicyMismatch)` |

All three are exported sentinels for `errors.Is`.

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
- **Key fetch helper.** A convenience that fetches/parses the well-known key could be added; kept out of this contract to keep verification offline and testable.
- **Placement (Data Harbor).** Whether verification runs frontend vs backend in PoC 2 is an open memo question; the function itself is transport/host agnostic.

## Implementing Files

- `sdk/verify_kas_receipt.go` — `VerifyKASReceipt`, `KASReceipt`, sentinel errors
- `sdk/verify_kas_receipt_test.go` — happy / tamper / policy-mismatch tests

## Test Requirements

- [ ] Happy path returns nil for a receipt produced by the KAS path
- [ ] Tampering any receipt field or the signature yields `ErrReceiptSignatureInvalid`
- [ ] A different policy body yields `ErrReceiptPolicyMismatch`
- [ ] Malformed input yields `ErrReceiptMalformed` (not a panic)
- [ ] Signature checked before policy (tampered+wrong-policy reports tamper)

## Change History

| Version | Date | Change | Migration |
|---------|------|--------|-----------|
| 1.0 | 2026-07-20 | Initial contract | — |
| 1.0 | 2026-07-28 | Implementation now imports the shared `lib/hashchain` module (moved out of `service/internal/`) instead of reimplementing the verification core; `KASReceipt` is a type alias for `hashchain.Receipt`. Public function signature, error sentinels, and behavior unchanged. | None — source-compatible |
