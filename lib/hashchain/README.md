# hashchain

Append-only, hash-chained, ECDSA-signed decision receipts — the crypto core of the
Attestable PDP PoC.

A *receipt* is a signed record that an authorization decision was made: who asked, over
which policy, what was decided, and where that decision sits in an ordered, tamper-evident
log. Receipts are produced by KAS on the rewrap path and verified by clients offline.

Contracts: [C1-LOGGING-KEY-MANAGER](../../architecture/CONTRACT-C1-LOGGING-KEY-MANAGER.1.2.md)
(component), [D1-KAS-RECEIPT](../../architecture/CONTRACT-D1-KAS-RECEIPT.1.1.md) (wire schema),
[I1-VERIFY-KAS-RECEIPT](../../architecture/CONTRACT-I1-VERIFY-KAS-RECEIPT.1.1.md) (verification).

## Sign and verify

Signing and verification are a symmetric pair. Neither needs a KAS, the OpenTDF SDK, or a
rewrap RPC — just a key and the policy body.

```go
signer, err := hashchain.NewSigner(privateKey,
    "https://kas.example.com/kas",  // kas_url: which service issued this
    "https://platform.example.com", // platform_endpoint: where its key is published
)

envelope, receipt, err := signer.SignPolicyBody(
    hashchain.OperationKASRewrap,
    policyBody,
    "maya@example.com",
    hashchain.DecisionPermit,
)

// Elsewhere, offline, holding only the envelope + the same policy body + the public key:
verified, err := hashchain.VerifyEnvelope(envelope, string(policyBody), &privateKey.PublicKey)
```

Runnable versions of both of these are in `example_test.go`.

Verification checks the signature **before** reading any field, then binds the authentic
receipt to two things the verifier already holds: the signing key (`kas_key_id` vs the key's
thumbprint) and the policy (`tdf_policy_hash` vs the body). Failures are distinguishable with
`errors.Is`: `ErrSignatureInvalid`, `ErrMalformed`, `ErrKeyIDMismatch`, `ErrPolicyMismatch`,
`ErrChainBroken`.

Two things verification deliberately does *not* do:

- **It does not mean access was granted.** A `DENY` receipt verifies just fine — that is the
  point. Check `receipt.Decision` yourself if you care about the outcome.
- **It does not fetch anything.** You supply the public key. In the platform SDK,
  `sdk.FetchKASReceiptKey` retrieves it from the issuer's well-known document.

## Chains

Receipts from one `Signer` form a chain: each carries the hash of the previous entry and a
gap-free sequence number. `VerifyChainContinuity` checks those links.

Continuity alone proves nothing about authenticity — an attacker who rewrites an entire log,
recomputing every `prev_entry_hash`, produces a chain that passes. Pair it with
per-receipt signature verification; neither check is sufficient alone.

The chain is per-`Signer`. Two `Signer`s, even over the same key, produce two independent
chains.

## The stdlib-only invariant

**This package imports the Go standard library and nothing else.** That is a hard constraint,
not a preference: PoC 2 (Authenticated Change Log for Data Harbor) lives in a separate
repository and vendors this package verbatim rather than importing it.

`import_guard_test.go` fails the build the moment a non-stdlib import appears in production
code, so this does not depend on review vigilance. Anything needing platform types, protos, or
third-party packages belongs in `service/trust` or the SDK, not here.

## Where this fits

| Layer | Package | Role |
|---|---|---|
| Core | `lib/hashchain` | Sign, verify, chain. Stdlib only, no I/O, no transport. |
| Producer | `service/trust.LoggingKeyManager` | Wraps a `Signer` with `KeyManager` delegation and platform logging. |
| Wire | `kas.KASReceiptEnvelope` (field 6 of `KeyAccessRewrapResult`) | Sole transport for receipts on the rewrap path. |
| Consumer | `sdk.VerifyRewrapReceipt`, `sdk.WithReceiptVerification` | Proto extraction, well-known key fetch, fail-closed enforcement on decrypt. |

## PoC scope

- The log returned by `Entries()` is in memory. Production needs a persistent append-only
  backend.
- KAS generates its receipt signing key fresh at every startup and never persists it, so
  receipts from a prior process lifetime cannot be verified against the current published key.
- There is no wire mechanism for exporting a contiguous run of receipts, so clients cannot
  verify chain continuity today — only individual receipts.
