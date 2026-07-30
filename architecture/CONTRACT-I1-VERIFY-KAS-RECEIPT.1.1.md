# CONTRACT-github.com/opentdf/platform:I1-VERIFY-KAS-RECEIPT.1.1

**Version:** 1.1
**Status:** active
**Owner:** OpenTDF Go SDK / Attestable PDP PoC (intern, Virtru Phase 2)
**Type:** Interface
**Cross-repo Promotability:** Partial — the verification *core* now lives in the stdlib-only `lib/hashchain` module and travels with it (see [[CONTRACT-C1-LOGGING-KEY-MANAGER]]); the SDK function surface around it is Go-SDK-specific.
**Source:** Context Brief — PoC 1: Attestable PDP Implementation (Test Plan, tests 1–3)

## Why this exists

The whole point of the PoC is that a client can verify a KAS decision **offline** — without calling KAS again. This contract defines that verification: given the receipt envelope from a rewrap response, the TDF policy body the client already holds, and the KAS signing public key (fetched from `.well-known`), it returns the parsed receipt iff the receipt is authentic and bound to that policy and that key.

The check itself is `hashchain.VerifyReceipt`, in the same stdlib-only module that produces receipts. That placement is deliberate: a verifier needs *nothing but* `lib/hashchain` — no SDK, no proto, no platform module — which is what makes PoC 2 (Data Harbor) able to vendor the package and verify receipts in a separate repo. The SDK layer above it owns only what is genuinely SDK-shaped: extracting the envelope from a proto message, the ergonomics option, and the well-known key fetch.

## Who needs this

- **SDK consumers / application developers** — enable `sdk.WithReceiptVerification(key)` for automatic verification, or call `VerifyRewrapReceipt` directly for manual control.
- **Verifiers outside the SDK** — call `hashchain.VerifyReceipt` with the two envelope strings, or `hashchain.VerifyEnvelope` when they hold a `hashchain.Envelope`; no SDK dependency required.
- **PoC 1 tests** — happy-path, tamper-detection, policy-mismatch, and kid-mismatch tests target these functions directly.
- **Future Consumer — Data Harbor frontend/backend (PoC 2)** — an open memo question is *where* verification belongs; `hashchain.VerifyReceipt` is the reference implementation of the check.

## Scenarios (illustrative)

### Scenario 1 — valid receipt verifies (happy path)

Maya's client reads `receipt_envelope` off a rewrap result, fetches the KAS public key, and calls `VerifyRewrapReceipt(result, policyBody, pubKey)`. The signature verifies, the recomputed policy hash matches, and the receipt's `kas_key_id` matches the thumbprint of the verifying key; the call returns the parsed receipt. Maya now has cryptographic proof of the decision.

### Scenario 2 — tampered receipt (negative)

An attacker flips a byte in the receipt (or the signature) in transit. Verification returns an error satisfying `errors.Is(err, ErrReceiptSignatureInvalid)`.

### Scenario 3 — wrong policy (negative)

The caller passes a different TDF policy body than the one the decision was about. The signature is valid, but the recomputed `tdf_policy_hash` differs; the call returns an error satisfying `errors.Is(err, ErrReceiptPolicyMismatch)`.

### Scenario 4 — receipt misdeclares its signing key (negative)

A receipt carries a valid signature but names a `kas_key_id` that is not the thumbprint of the key that verified it. Since the kid is what a holder would use to locate the verifying key from the well-known document, a receipt that lies about it is not usable as proof even though its bytes are authentic. The call returns `ErrReceiptKeyIDMismatch`. This check is free and fully offline: the published kid *is* `KeyThumbprint(pub)`, so it is derivable from the key the verifier already holds.

### Scenario 5 — verification without plumbing (ergonomics)

Maya does not want to hand-roll the extract/fetch/verify loop for every key access object. She fetches the key once with `FetchKASReceiptKey(ctx, endpoint)` and constructs her SDK with `sdk.WithReceiptVerification(key)`. From then on every `LoadTDF`/`Read` and every `BulkDecrypt` verifies each receipt automatically before any key material is unwrapped — she writes no verification code at all. A tampered receipt makes the decrypt itself fail.

### Scenario 6 — older KAS with no receipts (backward compat)

Maya points the same verifying SDK at a KAS that predates receipt support. Rewrap results carry no envelope, so there is nothing to verify and nothing to attack; verification is skipped per key access object and the decrypt succeeds unchanged. A missing receipt is not treated as a failed receipt.

## Interfaces

```go
// Package github.com/opentdf/platform/lib/hashchain — the verification core.
// Stdlib-only, so a verifier needs nothing else.

// VerifyReceipt verifies a KAS decision receipt offline.
//
//   receiptB64URL    — base64url(canonical receipt JSON), the envelope's `receipt`.
//   signatureB64URL  — base64url(DER ECDSA signature), the envelope's `signature`.
//   tdfPolicyBody    — the policy body the client holds (same bytes KAS hashed:
//                      the base64 policy string from the KAO).
//   pub              — the KAS receipt signing public key (ECDSA P-256),
//                      typically fetched from GET /.well-known/opentdf-configuration.
//
// Returns the parsed receipt and nil iff, in this order: the signature is
// authentic over the receipt bytes, the receipt's kas_key_id equals
// KeyThumbprint(pub), and its tdf_policy_hash equals HashBase64URL(tdfPolicyBody).
// On a binding failure it returns the parsed receipt alongside the error, for
// diagnostics.
func VerifyReceipt(receiptB64URL, signatureB64URL, tdfPolicyBody string, pub *ecdsa.PublicKey) (*Receipt, error)

// VerifyEnvelope verifies a receipt held as a hashchain.Envelope — the struct
// form of the same two strings, and what hashchain.Signer returns. It is
// exactly VerifyReceipt(env.Receipt, env.Signature, tdfPolicyBody, pub),
// including the error taxonomy and the ordering guarantee; it exists so that
// the verifying call is the direct mirror of the producing one
// (see [[CONTRACT-C1-LOGGING-KEY-MANAGER]] for Signer and Envelope) rather than
// requiring the caller to destructure the envelope by hand.
func VerifyEnvelope(env Envelope, tdfPolicyBody string, pub *ecdsa.PublicKey) (*Receipt, error)

var (
    ErrSignatureInvalid = errors.New("hashchain: signature verification failed")
    ErrMalformed        = errors.New("hashchain: malformed receipt")
    ErrPolicyMismatch   = errors.New("hashchain: policy hash mismatch")
    ErrKeyIDMismatch    = errors.New("hashchain: kas key id does not match signing key")
)
```

`VerifyEnvelope` completes a self-contained round trip inside `lib/hashchain`, with no SDK, proto, or transport involved:

```go
signer, _ := hashchain.NewSigner(priv, kasURL, platformEndpoint)
env, _, _ := signer.SignPolicyBody(hashchain.OperationKASRewrap, policyBody, entityID, hashchain.DecisionPermit)
receipt, err := hashchain.VerifyEnvelope(env, string(policyBody), &priv.PublicKey)
```

```go
// Package github.com/opentdf/platform/sdk — the SDK surface.

// KASReceipt is the schema in CONTRACT-D1-KAS-RECEIPT — a type alias for the
// canonical hashchain.Receipt, so the SDK and KAS server share one definition.
type KASReceipt = hashchain.Receipt

// The SDK's sentinels are aliases of hashchain's, so errors.Is matches against
// either package and callers are never forced to import hashchain to branch on
// a failure.
var (
    ErrReceiptMalformed        = hashchain.ErrMalformed
    ErrReceiptSignatureInvalid = hashchain.ErrSignatureInvalid
    ErrReceiptPolicyMismatch   = hashchain.ErrPolicyMismatch
    ErrReceiptKeyIDMismatch    = hashchain.ErrKeyIDMismatch
    ErrReceiptMissing          = errors.New("kas receipt: no receipt present") // SDK-only: a transport concern
)

// VerifyRewrapReceipt verifies the receipt attached to one rewrap result. It
// extracts the envelope from the typed KeyAccessRewrapResult.receipt_envelope
// proto field — the sole transport — and delegates the verification itself to
// hashchain.VerifyReceipt. Returns ErrReceiptMissing when the result carries no
// receipt. Offline: it performs no I/O.
func VerifyRewrapReceipt(result *kas.KeyAccessRewrapResult, tdfPolicyBody string, kasPublicKey *ecdsa.PublicKey) (*KASReceipt, error)

// --- Ergonomics layer (the only part of this contract that does I/O) ---

// FetchKASReceiptKey fetches the KAS receipt signing key published under the
// "kas" namespace of GET {platformEndpoint}/.well-known/opentdf-configuration
// (see CONTRACT-C1-LOGGING-KEY-MANAGER), and returns the parsed ECDSA P-256
// public key together with its key id. A receipt's platform_endpoint field is
// the value to pass here.
//
// The document shape it reads:
//   {"kas": {"receipt_signing_key": {"kid": "...", "alg": "ES256",
//                                    "public_key_pem": "-----BEGIN PUBLIC KEY-----..."}}}
//
// The caller's ctx governs cancellation; an internal timeout bounds the request
// on top of it. Returns ErrReceiptKeyNotFound when the platform publishes no
// receipt signing key, which lets a caller distinguish "this KAS does not do
// receipts" from a transport failure.
func FetchKASReceiptKey(ctx context.Context, platformEndpoint string) (*ecdsa.PublicKey, string, error)

// WithReceiptVerification enables automatic receipt verification on the decrypt
// path for every TDF read through this SDK, including BulkDecrypt. It lives in
// sdk/options.go with the other SDK options and follows the standard functional-
// option shape. Omitting it leaves the decrypt flow byte-for-byte unchanged.
func WithReceiptVerification(kasPublicKey *ecdsa.PublicKey) Option
```

## Behavioral Contracts

| Behavior | Specification |
|----------|--------------|
| Valid receipt + matching policy + matching kid | Returns `(*KASReceipt, nil)` |
| Signature mismatch (tamper) | Returns `ErrReceiptSignatureInvalid`; no receipt is returned, since its fields cannot be trusted |
| Key id mismatch | Returns `ErrReceiptKeyIDMismatch` (only after the signature verifies); receipt returned for diagnostics |
| Policy hash mismatch | Returns `ErrReceiptPolicyMismatch` (only after the signature verifies); receipt returned for diagnostics |
| Malformed envelope / receipt (bad base64, bad JSON) | Returns `ErrReceiptMalformed` (wrapped with detail) |
| Nil public key | Returns `ErrReceiptMalformed` rather than panicking |
| Verification order | Signature is verified **before** any field is read, so a tampered receipt reports tamper rather than a downstream binding mismatch |
| `VerifyEnvelope` equivalence | Exactly `VerifyReceipt(env.Receipt, env.Signature, tdfPolicyBody, pub)` — same result, same sentinels, same ordering. It is a spelling of the same check, not a second one, and MUST NOT diverge |
| No network | Pure/offline; performs no I/O |
| Hash/sig algorithms | SHA-256, base64url(no pad); ECDSA P-256 DER — must match [[CONTRACT-D1-KAS-RECEIPT]] exactly |
| Determinism | Same inputs → same result |
| Carriage (`VerifyRewrapReceipt`) | Reads `receipt_envelope` only; a result without it → `ErrReceiptMissing` |
| Option is opt-in | Without `WithReceiptVerification` the verification key is nil and the decrypt path short-circuits before touching any receipt — no behavior change, no added latency |
| Verification precedes unwrap | The check runs on the rewrap response before any wrapped key is decrypted, so unverified key material is never used |
| Fail closed | A receipt that fails verification fails the entire decrypt, not just that key access object. A caller who opted in gets no data rather than unverified data |
| Missing receipt is not a failure | `ErrReceiptMissing` is skipped per key access object, so a KAS that never claimed receipt support still decrypts |
| Error attribution | Decrypt-path failures wrap the underlying sentinel with `%w` and name the failing key access object id and policy id |
| Policy binding source | Each result is checked against the policy body of *its own* request (matched by policy id), so a receipt authentic for one TDF cannot satisfy another in a bulk decrypt |
| Scope | Configured at the SDK level only; there is deliberately no per-read `TDFReaderOption` override |
| `FetchKASReceiptKey` I/O | Caller ctx honored, bounded timeout, capped response body, TLS 1.2 minimum, `https` assumed when the endpoint has no scheme; non-ECDSA keys are rejected |

## Error Contracts

| Error | When | Match |
|-------|------|-------|
| `ErrReceiptMalformed` | Envelope/receipt fails base64 or JSON decode; nil key; also a well-known key that is not parseable ECDSA PKIX PEM | `errors.Is(err, ErrReceiptMalformed)` |
| `ErrReceiptSignatureInvalid` | ECDSA signature does not verify over the receipt bytes | `errors.Is(err, ErrReceiptSignatureInvalid)` |
| `ErrReceiptKeyIDMismatch` | `kas_key_id` ≠ `KeyThumbprint(kasPublicKey)` | `errors.Is(err, ErrReceiptKeyIDMismatch)` |
| `ErrReceiptPolicyMismatch` | `tdf_policy_hash` ≠ `base64url(SHA-256(tdfPolicyBody))` | `errors.Is(err, ErrReceiptPolicyMismatch)` |
| `ErrReceiptMissing` | A rewrap result carries no `receipt_envelope` | `errors.Is(err, ErrReceiptMissing)` |
| `ErrReceiptKeyNotFound` | Well-known configuration publishes no `kas.receipt_signing_key` | `errors.Is(err, ErrReceiptKeyNotFound)` |

All are exported sentinels for `errors.Is`, survive the wrapping the decrypt path applies, and — except `ErrReceiptMissing` and `ErrReceiptKeyNotFound`, which are SDK-only — match their `hashchain` counterparts equally.

## Dependencies

- Verification core: `lib/hashchain`, Go stdlib only.
- SDK layer: stdlib plus `lib/hashchain` and `protocol/go/kas` (for the typed envelope field).
- Consumes the schema in [[CONTRACT-D1-KAS-RECEIPT]] and the signature produced by [[CONTRACT-C1-LOGGING-KEY-MANAGER]].

## Cross-references

- **Produced by:** [[CONTRACT-C1-LOGGING-KEY-MANAGER]] in the shape of [[CONTRACT-D1-KAS-RECEIPT]].
- **Design decisions:** DD4 (envelope), DD3 (key id / well-known publication).
- **Test plan:** Context Brief tests 1 (happy), 2 (tamper), 3 (policy mismatch), 4 (backward compat — asserts a receipt-unaware client is unaffected; does not call this function).

## Future evolution

These are the known gaps between the PoC surface and a production one. None are blocking for PoC 1; all were consciously deferred.

- **Self-contained resolution.** A receipt now carries everything needed to verify it (`platform_endpoint`, `kas_key_id`), but no function walks that path: a caller still fetches the key separately and hands it in. A `VerifyReceiptSelfContained(receipt)` that reads `platform_endpoint`, fetches the well-known key, and verifies would close the loop — and needs a trust policy first (which endpoints may a receipt point at?), since blindly fetching a key named by the artifact you are verifying is circular unless the endpoint is pinned or allow-listed. That design question is why it is deferred rather than built.
- **`WithReceiptVerificationFromWellKnown()`.** The option takes an explicit key rather than fetching one implicitly, to keep the decision to trust a key in the caller's hands. A variant that fetches from the SDK's own platform endpoint at construction time is the obvious ergonomic next step, and is safe in a way the self-contained resolver is not — the endpoint comes from the caller's SDK config, not from the receipt.
- **Surfacing the verified receipt.** Verification currently discards the parsed receipt on the decrypt path. A `Reader.Receipts()` accessor exposing decision, sequence number, and endpoints would let callers log or persist the proof, rather than only learning that verification passed.
- **Chain verification.** This verifies a single receipt. `hashchain.VerifyChainContinuity` exists, and `hashchain.Signer` now maintains the chain that would feed it, but nothing on the wire lets a client collect a contiguous run of receipts — see the chain-export note in [[CONTRACT-D1-KAS-RECEIPT]]. The missing half is transport, not verification logic.
- **Key rotation / kid selection.** `FetchKASReceiptKey` returns a single current key and its kid. A client holding receipts signed under a rotated key will need a kid→key map; the receipt already carries `kas_key_id` to support this.
- **Placement (Data Harbor).** Whether verification runs frontend vs backend in PoC 2 is an open memo question; `hashchain.VerifyReceipt` is transport/host agnostic and carries no SDK dependency, so either placement works.

## Implementing Files

- `lib/hashchain/hashchain.go` — `VerifyReceipt` and the shared sentinels (pure, no I/O, stdlib only)
- `lib/hashchain/hashchain_test.go` — happy / tamper / wrong-key / policy-mismatch / kid-mismatch / malformed / ordering tests
- `lib/hashchain/signer.go` — `VerifyEnvelope` (the `Signer`/`Envelope` producing surface it mirrors is owned by [[CONTRACT-C1-LOGGING-KEY-MANAGER]])
- `lib/hashchain/signer_test.go` — `VerifyEnvelope` round-trip and error-taxonomy tests
- `lib/hashchain/example_test.go` — runnable godoc examples for the sign→verify round trip
- `sdk/verify_kas_receipt.go` — `VerifyRewrapReceipt`, `KASReceipt`, the SDK error aliases
- `sdk/verify_kas_receipt_test.go` — proto-transport and error-aliasing tests
- `sdk/receipt_verification.go` — `FetchKASReceiptKey`, `ErrReceiptKeyNotFound`
- `sdk/receipt_verification_test.go` — decrypt-seam and well-known fetch tests
- `sdk/options.go` — `WithReceiptVerification`
- `sdk/kas_client.go` — `(*KASClient).verifyRewrapReceipts`, called from `unwrap` before the EC/RSA response handlers
- `sdk/tdf_config.go`, `sdk/tdf.go`, `sdk/bulk.go` — plumb the key from SDK config to `KASClient` on both the single-read and bulk paths
- `sdk/tdf_test.go` — `Test_ReceiptVerification_EndToEnd`, a full encrypt→decrypt round trip against a receipt-signing fake KAS

## Test Requirements

- [x] Happy path returns the receipt for one produced by the KAS path
- [x] Tampering any receipt field or the signature yields `ErrReceiptSignatureInvalid`
- [x] A different policy body yields `ErrReceiptPolicyMismatch`
- [x] A receipt whose `kas_key_id` is not the signing key's thumbprint yields `ErrReceiptKeyIDMismatch`
- [x] Malformed input and a nil key yield `ErrReceiptMalformed` (not a panic)
- [x] Signature checked before bindings (tampered + wrong-policy reports tamper)
- [x] SDK sentinels are `errors.Is`-matchable against both the SDK and `hashchain` names
- [x] `lib/hashchain` still imports only stdlib after the core moved in
- [x] `VerifyEnvelope` accepts what `Signer.Sign` produces, with no SDK or transport in between
- [x] `VerifyEnvelope` yields `ErrPolicyMismatch` for a different policy body and `ErrSignatureInvalid` for a wrong key — the same sentinels `VerifyReceipt` yields
- [x] A `DENY` receipt verifies successfully (verification attests authenticity, not permission)
- [x] The godoc example demonstrating the round trip compiles and produces its declared output
- [x] Decrypt with verification enabled and a valid receipt succeeds
- [x] Decrypt with verification enabled and a tampered receipt fails with `ErrReceiptSignatureInvalid`
- [x] Decrypt with verification enabled and a mislabeled kid fails with `ErrReceiptKeyIDMismatch`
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
| 1.0 | 2026-07-29 | Added the ergonomics layer: `FetchKASReceiptKey`, the `WithReceiptVerification` SDK option, and automatic fail-closed verification on the decrypt path (single read and bulk). Documented `VerifyRewrapReceipt`, `ErrReceiptMissing`, and `ErrReceiptKeyNotFound`. | None — purely additive |
| 1.0 | 2026-07-29 | **Breaking, PoC-internal.** The verification core moved from the SDK into `lib/hashchain` as `VerifyReceipt`, so a verifier no longer needs the SDK. Consequences: `sdk.VerifyKASReceipt` is **removed** (its metadata carriage no longer exists — see [[CONTRACT-D1-KAS-RECEIPT]] 1.1); `VerifyRewrapReceipt` reads the typed proto field only; `FetchKASReceiptKey` takes a `context.Context` first argument; `WithReceiptVerification` moved to `sdk/options.go`; `ErrReceiptKeyIDMismatch` added, and the SDK sentinels are now aliases of the `hashchain` ones. Recorded under 1.0 rather than as a bump because the removed surface only ever shipped on this PoC branch and has no external consumers. | Replace `VerifyKASReceipt(envelope, ...)` with `VerifyRewrapReceipt(result, ...)`; pass a ctx to `FetchKASReceiptKey`. Verifiers outside the SDK should call `hashchain.VerifyReceipt` directly. |
| 1.1 | 2026-07-30 | Adds `hashchain.VerifyEnvelope` to the verification surface: the same check as `VerifyReceipt`, taking the `hashchain.Envelope` struct that the new `hashchain.Signer` produces, so the verifying call directly mirrors the producing one (see [[CONTRACT-C1-LOGGING-KEY-MANAGER]] 1.2). `VerifyReceipt`, `VerifyRewrapReceipt`, `FetchKASReceiptKey`, `WithReceiptVerification`, every sentinel, and all verification behavior are unchanged. **[[CONTRACT-D1-KAS-RECEIPT]] is unchanged** — the wire schema is untouched, so previously produced receipts verify exactly as before. This entry also resolves the standing filename/version skew: the body was substantially rewritten under 1.0 in commit `c27b453f` while the filename stayed at 1.0. | None — purely additive. Existing callers of `VerifyReceipt` need no change. |
