# CONTRACT-github.com/opentdf/platform:D1-KAS-RECEIPT.1.1

**Version:** 1.1
**Status:** active
**Owner:** KAS / Attestable PDP PoC (intern, Virtru Phase 2)
**Type:** Data Model
**Cross-repo Promotability:** Yes — the receipt JSON is a wire format; both the producer (this repo's KAS) and any verifier (this repo's SDK, and PoC 2 Data Harbor) must agree on it byte-for-byte.
**Source:** Context Brief — PoC 1: Attestable PDP Implementation (design decisions 1 & 4)

## Why this exists

This contract pins the **exact wire shape** of a KAS decision receipt and the envelope that carries it. Because the receipt is hashed and signed, the producer and every verifier must serialize/parse identical bytes — a single renamed field or reordered key silently breaks every signature. Pinning it as a Data Model contract makes that agreement explicit and change-controlled. It is the data flowing between [[CONTRACT-C1-LOGGING-KEY-MANAGER]] (producer) and [[CONTRACT-I1-VERIFY-KAS-RECEIPT]] (consumer). The schema is intentionally operation-agnostic (`operation_type`) so PoC 2 / PRE can reuse it without a format change (DD5).

## Who needs this

- **`lib/hashchain.Receipt`** — the Go struct whose JSON tags define this schema.
- **`service/kas/access/rewrap.go`** — writes the envelope into the typed `KeyAccessRewrapResult.receipt_envelope` proto field, the sole transport.
- **`service/kas/kas.proto`** — defines the typed `KASReceiptEnvelope` transport message (and the informational `KASReceipt` schema message).
- **`lib/hashchain.VerifyReceipt`** — parses envelope + receipt and recomputes the policy hash; see [[CONTRACT-I1-VERIFY-KAS-RECEIPT]].
- **Future Consumer — PoC 2 Data Harbor** — reuses `operation_type` for a non-rewrap operation without changing the schema.

## Scenarios (illustrative)

### Scenario 1 — a PERMIT receipt on the wire

KAS permits Maya's rewrap. The receipt records `operation_type: "KAS_REWRAP"`, the base64url SHA-256 of the TDF policy body, Maya's `sub` claim as `entity_id`, `decision: "PERMIT"`, an RFC3339 timestamp, `log_sequence_number: 42`, the previous entry's hash, the KAS key id, the issuing KAS URL, and the platform endpoint publishing the signing key. The receipt JSON is base64url-encoded, signed, and both strings are set on `KeyAccessRewrapResult.receipt_envelope`.

### Scenario 2 — a DENY receipt

Access is forbidden. The KAO fails with a receipt where `decision: "DENY"`. The receipt is still produced, chained, and signed — a denial is as attestable as a permit. `tdf_policy_hash` still binds the receipt to the specific policy the decision was about.

### Scenario 3 — the receipt is self-locating

Maya forwards a receipt to an auditor who has never seen this deployment. `platform_endpoint` tells the auditor which origin serves `GET /.well-known/opentdf-configuration`; `kas_key_id` says which published key to expect there; `kas_url` names the issuing service. The receipt alone is enough to obtain the verifying key.

### Scenario 4 — old client ignores the field (backward compatibility)

A client that reads only `kas_wrapped_key` sees no behavioral difference: `receipt_envelope` is a proto field that unaware clients skip.

## Interfaces

### Receipt (the signed inner document)

Canonical JSON, keys in this order, no extra whitespace beyond Go's `encoding/json` default:

```json
{
  "operation_type": "KAS_REWRAP",
  "tdf_policy_hash": "<base64url(SHA-256(TDF policy body bytes)), no padding>",
  "entity_id": "<sub claim from the requesting entity's JWT>",
  "decision": "PERMIT",
  "timestamp": "<RFC3339>",
  "log_sequence_number": 0,
  "prev_entry_hash": "<base64url(SHA-256(previous receipt JSON)), no padding; \"\" for first entry>",
  "kas_key_id": "<base64url(SHA-256(DER SubjectPublicKeyInfo)) of the KAS signing public key>",
  "kas_url": "<public endpoint of the issuing KAS; \"\" if unknown>",
  "platform_endpoint": "<public base URL of the platform serving the well-known document; \"\" if unknown>"
}
```

| Field | Type | Notes |
|-------|------|-------|
| `operation_type` | string | Only `KAS_REWRAP` in PoC 1. Enum is open for extension (DD4/DD5). |
| `tdf_policy_hash` | string | `base64url(SHA-256(policy body))`. Producer hashes `req.GetPolicy().GetBody()`; verifier hashes the caller-supplied `tdfPolicyBody`. Both MUST hash the same bytes. |
| `entity_id` | string | `sub` claim; MAY be empty if absent. |
| `decision` | string | `PERMIT`, `DENY`, or `INDETERMINATE`. `PERMIT`/`DENY` are genuine policy access decisions; `INDETERMINATE` records that KAS did not reach a policy decision for the KAO (internal error, malformed request, or a KAO that never reached policy evaluation) so a receipt never signs `DENY` for a non-denial. Value set is open for additive extension. |
| `timestamp` | string | RFC3339, UTC. |
| `log_sequence_number` | uint64 (JSON number) | Per-KAS-instance, starts at 0, strictly monotonic. |
| `prev_entry_hash` | string | Empty string for the first entry; otherwise `ComputeReceiptHash(prev)`. |
| `kas_key_id` | string | SPKI thumbprint of the signing key, matching the well-known published `kid`. Because it is a thumbprint and not an opaque label, a verifier checks it **offline** against the key that verified the signature — see [[CONTRACT-I1-VERIFY-KAS-RECEIPT]]. |
| `kas_url` | string | Public endpoint of the issuing KAS, identifying which service signed the receipt. May carry a path (`https://host/kas`). Self-asserted but covered by the signature. MAY be empty when KAS could not determine its own URL. |
| `platform_endpoint` | string | Public base URL of the platform hosting the issuing KAS — the origin serving `GET /.well-known/opentdf-configuration`, where the signing key is published. **Distinct from `kas_url`:** the well-known document is served from the platform root, so a verifier resolving a key from a receipt alone needs this field, not `kas_url`. Sourced from the server's configured public hostname. Self-asserted but covered by the signature. MAY be empty when unknown. Additive field (see Change History). |

### Envelope (the carried pair)

```json
{
  "receipt":   "<base64url(receipt_json)>",
  "signature": "<base64url(ECDSA P-256/SHA-256 DER signature over receipt_json)>"
}
```

### Transport

The envelope travels in exactly one carrier: **`KeyAccessRewrapResult.receipt_envelope`** (field `6`), a `KASReceiptEnvelope` message whose `receipt` and `signature` string fields hold the base64url pair directly, with no outer wrapping. This is an additive, non-breaking proto field; existing fields are unchanged. One receipt is produced **per KAO** (each KAO has its own policy hash and decision).

The informational `KASReceipt` proto message mirrors the ten receipt JSON fields for typed clients, but it is **not** the signed payload: proto serialization is not deterministic, so the authoritative signed bytes remain the base64url canonical JSON in `KASReceiptEnvelope.receipt`.

### Well-known published key

Published via `wellknownconfiguration.RegisterConfiguration("kas", ...)` so a client can fetch it from `GET /.well-known/opentdf-configuration` on `platform_endpoint`:

```json
{ "receipt_signing_key": { "kid": "<kas_key_id>", "alg": "ES256", "public_key_pem": "<PEM SPKI>" } }
```

## Behavioral Contracts

| Behavior | Specification |
|----------|--------------|
| Field set & names | Exactly the ten fields above, with exactly these JSON tags, in this order |
| Canonical bytes | The bytes signed == the bytes hashed == `MarshalReceipt(Receipt)`; verifier must reconstruct identical bytes from the base64url `receipt` field (it does not re-marshal; it verifies over the decoded bytes) |
| Hash algorithm | SHA-256 everywhere; base64url **without padding** for hashes and inner envelope fields |
| Signature algorithm | ECDSA P-256, SHA-256 digest, DER (ASN.1) encoding |
| `kas_key_id` derivation | `base64url(SHA-256(DER SPKI))` of the signing public key — the same value published as the well-known `kid`, so it is verifiable offline |
| Transport | `KeyAccessRewrapResult.receipt_envelope` (field 6) only |
| Typed field carriage | `KASReceiptEnvelope.receipt`/`.signature` are the base64url pair set directly (no outer `base64(JSON(...))` wrapping) |
| Additive | Presence of a receipt MUST NOT alter any other field or client behavior |
| Absent receipt | On producer-side receipt failure, the field is simply left unset (no empty/partial receipt) |

## Error Contracts

This is a data contract; runtime errors live with the producer ([[CONTRACT-C1-LOGGING-KEY-MANAGER]]) and consumer ([[CONTRACT-I1-VERIFY-KAS-RECEIPT]]). A structurally invalid envelope/receipt MUST be rejected by the verifier (never silently treated as valid).

## Dependencies

- Serialized by `lib/hashchain` (`MarshalReceipt`).
- Transported by `KeyAccessRewrapResult.receipt_envelope` (typed `KASReceiptEnvelope`, field 6 — additive, non-breaking).
- Key published by `service/wellknownconfiguration`.

## Cross-references

- **Producer:** [[CONTRACT-C1-LOGGING-KEY-MANAGER]]
- **Consumer:** [[CONTRACT-I1-VERIFY-KAS-RECEIPT]]
- **Design decisions:** DD1 (metadata-map carriage — **superseded**, see Change History), DD4 (schema + envelope), DD5 (operation-agnostic for PRE).

## Future evolution

- **Additive fields only.** New fields may be appended; renaming/removing/reordering existing fields is a **major bump** (breaks all signatures).
- **`operation_type` values.** New operations (e.g. PRE re-encryption in PoC 2) add enum values without a format change.
- **`alg` field.** PoC fixes ES256. Supporting additional signing algorithms would add negotiation and is a minor/major bump depending on wire impact.
- **Chain export.** The receipt carries `log_sequence_number` and `prev_entry_hash`, but nothing on the wire lets a holder fetch neighbouring entries to check continuity. A production deployment needs an endpoint (or receipt field) exposing the chain.

## Cross-repo promotion notes

- **Universal invariants:** field names/tags, SHA-256 + base64url(no pad), ECDSA P-256/SHA-256/DER, empty `prev_entry_hash` for the first entry.
- **Per-project customization:** additive fields and new `operation_type` values.
- **Specialization-contract naming:** `CONTRACT-<ID>-<REPO>.{MAJOR}.{MINOR}`.
- **Candidate adopting repos:** Data Harbor (PoC 2).

## Implementing Files

- `lib/hashchain/hashchain.go` — `Receipt` struct + `MarshalReceipt`
- `service/kas/kas.proto` — `KASReceiptEnvelope` transport message, `KASReceipt` schema message, `KeyAccessRewrapResult.receipt_envelope` field
- `service/kas/access/rewrap.go` — sets the envelope on the typed field
- `service/trust/logging_key_manager.go` — `ReceiptEnvelope` (structured) + `AppendReceiptEnvelope`
- `service/kas/kas.go` — well-known key publication, `platform_endpoint` sourcing
- `sdk/verify_kas_receipt.go` — `VerifyRewrapReceipt` (typed-field extraction)

## Test Requirements

- [x] Round-trip: `MarshalReceipt` → base64url → decode → `VerifySignature` succeeds
- [x] Producer envelope decodes to `{receipt, signature}` with base64url inner fields
- [x] `tdf_policy_hash` computed by producer equals SDK recomputation over the same policy body
- [x] Typed field: the receipt is readable and verifiable from `KeyAccessRewrapResult.receipt_envelope`
- [x] `platform_endpoint` and `kas_url` survive the producer → wire → verifier round trip and are distinct values
- [x] `kas_key_id` equals the SPKI thumbprint of the key published at the well-known endpoint
- [x] Backward compatibility: a consumer ignoring `receipt_envelope` is unaffected; attestation changes no other field

## Change History

| Version | Date | Change | Migration |
|---------|------|--------|-----------|
| 1.0 | 2026-07-20 | Initial contract | — |
| 1.0 | 2026-07-22 | Add `INDETERMINATE` to the `decision` enum (additive value; existing receipts/signatures unaffected) | none |
| 1.0 | 2026-07-27 | Add `kas_url` field (appended last) so receipts are self-locating | none |
| 1.0 | 2026-07-28 | Add a typed proto transport: `KASReceiptEnvelope` message and `KeyAccessRewrapResult.receipt_envelope` field 6, dual-written with the legacy `X-KAS-Receipt` metadata entry | none |
| 1.1 | 2026-07-29 | **Documents the schema as it now stands, folding in the 1.0-era additive changes above.** New in this revision: (a) `platform_endpoint` appended as the tenth field, so a receipt names the origin publishing the key that verifies it — the earlier `kas_url` addition identified the KAS service but not the well-known origin; (b) the legacy `X-KAS-Receipt` metadata carriage is **removed**, leaving `receipt_envelope` as the sole transport (DD1 superseded); (c) `kas_key_id` documented as an SPKI thumbprint that verifiers check offline. The signed bytes of a receipt whose `platform_endpoint` is empty are unchanged, so existing signatures remain valid. | Producer and verifier must both be on this revision: the metadata entry a pre-1.1 verifier reads is no longer written. Safe here — that carriage only ever shipped on this branch and has no external consumers. |
