# CONTRACT-github.com/opentdf/platform:D1-KAS-RECEIPT.1.0

**Version:** 1.0
**Status:** active
**Owner:** KAS / Attestable PDP PoC (intern, Virtru Phase 2)
**Type:** Data Model
**Cross-repo Promotability:** Yes — the receipt JSON is a wire format; both the producer (this repo's KAS) and any verifier (this repo's SDK, and PoC 2 Data Harbor) must agree on it byte-for-byte.
**Source:** Context Brief — PoC 1: Attestable PDP Implementation (design decisions 1 & 4)

## Why this exists

This contract pins the **exact wire shape** of a KAS decision receipt and the envelope that carries it. Because the receipt is hashed and signed, the producer and every verifier must serialize/parse identical bytes — a single renamed field or reordered key silently breaks every signature. Pinning it as a Data Model contract makes that agreement explicit and change-controlled. It is the data flowing between [[CONTRACT-C1-LOGGING-KEY-MANAGER]] (producer) and [[CONTRACT-I1-VERIFY-KAS-RECEIPT]] (consumer). The schema is intentionally operation-agnostic (`operation_type`) so PoC 2 / PRE can reuse it without a format change (DD5).

## Who needs this

- **`lib/hashchain.Receipt`** — the Go struct whose JSON tags define this schema.
- **`service/kas/access/rewrap.go`** — dual-writes the envelope into the typed `KeyAccessRewrapResult.receipt_envelope` proto field and (for backward compatibility) the legacy `X-KAS-Receipt` metadata key (DD1).
- **`service/kas/kas.proto`** — defines the typed `KASReceiptEnvelope` transport message (and the informational `KASReceipt` schema message).
- **`sdk` `VerifyKASReceipt`** — parses envelope + receipt and recomputes the policy hash; see [[CONTRACT-I1-VERIFY-KAS-RECEIPT]].
- **Future Consumer — PoC 2 Data Harbor** — reuses `operation_type` for a non-rewrap operation without changing the schema.

## Scenarios (illustrative)

### Scenario 1 — a PERMIT receipt on the wire

KAS permits Maya's rewrap. The receipt records `operation_type: "KAS_REWRAP"`, the base64url SHA-256 of the TDF policy body, Maya's `sub` claim as `entity_id`, `decision: "PERMIT"`, an RFC3339 timestamp, `log_sequence_number: 42`, the previous entry's hash, and the KAS key id. The receipt JSON is base64url-encoded, signed, and both are wrapped in the envelope, which is base64-encoded into `X-KAS-Receipt`.

### Scenario 2 — a DENY receipt

Access is forbidden. The KAO fails with a receipt where `decision: "DENY"`. The receipt is still produced, chained, and signed — a denial is as attestable as a permit. `tdf_policy_hash` still binds the receipt to the specific policy the decision was about.

### Scenario 3 — old client ignores the field (backward compatibility)

A client that reads only `kas_wrapped_key` and never inspects `metadata` sees no behavioral difference; `X-KAS-Receipt` is additive to a map that already carried `X-Required-Obligations`.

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
  "kas_url": "<public endpoint of the issuing KAS; \"\" if unknown>"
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
| `kas_key_id` | string | Matches the well-known published key id. |
| `kas_url` | string | Public endpoint of the issuing KAS, making the receipt self-locating (holder resolves which KAS signed it and where to fetch the verifying key). Self-asserted but covered by the signature. MAY be empty when KAS could not determine its own URL. Additive field (see Change History). |

### Envelope (the injected value)

```json
{
  "receipt":   "<base64url(receipt_json)>",
  "signature": "<base64url(ECDSA P-256/SHA-256 DER signature over receipt_json)>"
}
```

The envelope's two fields — `receipt` (base64url of the receipt JSON) and `signature` (base64url of the DER signature) — are the same pair carried by both transports below. Only their outer packaging differs.

### Transport

The same envelope is **dual-written** into two carriers on `KeyAccessRewrapResult`; verifiers should prefer the typed field and fall back to the metadata entry:

1. **Typed proto field (preferred).** `KeyAccessRewrapResult.receipt_envelope` (field `6`), a `KASReceiptEnvelope` message with `receipt` and `signature` string fields set directly (no outer wrapping). Added as an additive, non-breaking proto change; existing fields are unchanged.
2. **Legacy metadata entry (backward compatibility).** `KeyAccessRewrapResult.metadata` (proto `map<string, google.protobuf.Value>`) under key `X-KAS-Receipt` — same map already used for `X-Required-Obligations` (DD1). The metadata **value** is `base64(JSON(envelope))` (standard base64), set via `structpb.NewStringValue(...)`: two encoding layers, where the outer base64 wraps the whole envelope JSON and the inner `receipt`/`signature` fields are base64url.

Both carriers hold the identical signed receipt, so a verifier reproduces the same bytes and the same result from either. One receipt is produced **per KAO** (each KAO has its own policy hash and decision).

The informational `KASReceipt` proto message mirrors the nine receipt JSON fields for typed clients, but it is **not** the signed payload: the authoritative signed bytes remain the base64url canonical JSON in `KASReceiptEnvelope.receipt`.

### Well-known published key

Published via `wellknownconfiguration.RegisterConfiguration("kas", ...)` so a client can fetch it from `GET /.well-known/opentdf-configuration`:

```json
{ "receipt_signing_key": { "kid": "<kas_key_id>", "alg": "ES256", "public_key_pem": "<PEM SPKI>" } }
```

## Behavioral Contracts

| Behavior | Specification |
|----------|--------------|
| Field set & names | Exactly the nine fields above, with exactly these JSON tags |
| Canonical bytes | The bytes signed == the bytes hashed == `MarshalReceipt(Receipt)`; verifier must reconstruct identical bytes from the base64url `receipt` field (it does not re-marshal; it verifies over the decoded bytes) |
| Hash algorithm | SHA-256 everywhere; base64url **without padding** for hashes and inner envelope fields |
| Signature algorithm | ECDSA P-256, SHA-256 digest, DER (ASN.1) encoding |
| Transport | Dual-written to the typed `KeyAccessRewrapResult.receipt_envelope` (field 6) and the legacy `X-KAS-Receipt` metadata key; both carry the identical envelope. Verifiers prefer the typed field, fall back to metadata |
| Metadata key | Literal `X-KAS-Receipt` |
| Typed field carriage | `KASReceiptEnvelope.receipt`/`.signature` are the base64url pair set directly (no outer `base64(JSON(...))` wrapping) |
| Additive | Presence of either carrier MUST NOT alter any other field or client behavior; the proto field is additive (new field number, existing fields untouched) |
| Absent receipt | On producer-side receipt failure, both carriers are simply omitted (no empty/partial receipt) |

## Error Contracts

This is a data contract; runtime errors live with the producer ([[CONTRACT-C1-LOGGING-KEY-MANAGER]]) and consumer ([[CONTRACT-I1-VERIFY-KAS-RECEIPT]]). A structurally invalid envelope/receipt MUST be rejected by the verifier (never silently treated as valid).

## Dependencies

- Serialized by `lib/hashchain` (`MarshalReceipt`).
- Transported by `KeyAccessRewrapResult.receipt_envelope` (typed `KASReceiptEnvelope`, field 6 — additive, non-breaking) and, for backward compatibility, `KeyAccessRewrapResult.metadata["X-KAS-Receipt"]`.
- Key published by `service/wellknownconfiguration`.

## Cross-references

- **Producer:** [[CONTRACT-C1-LOGGING-KEY-MANAGER]]
- **Consumer:** [[CONTRACT-I1-VERIFY-KAS-RECEIPT]]
- **Design decisions:** DD1 (metadata-map carriage, retained for backward compatibility), DD4 (schema + envelope), DD5 (operation-agnostic for PRE). The typed `receipt_envelope` proto field supersedes DD1's metadata-only carriage as the preferred transport while keeping the metadata entry for older clients.

## Future evolution

- **Additive fields only.** New fields may be appended; renaming/removing/reordering existing fields is a **major bump** (breaks all signatures).
- **`operation_type` values.** New operations (e.g. PRE re-encryption in PoC 2) add enum values without a format change.
- **`alg` field.** PoC fixes ES256. Supporting additional signing algorithms would add negotiation and is a minor/major bump depending on wire impact.
- **Version bump before production.** The `INDETERMINATE` decision value was added additively under 1.0 during the PoC because there are no external consumers yet. Before this contract ships to any external consumer, cut a **1.1** minor bump to record that enum addition properly; the value set has been frozen since 2026-07-22, so 1.1 documents the already-shipped shape rather than introducing a new change.

## Cross-repo promotion notes

- **Universal invariants:** field names/tags, SHA-256 + base64url(no pad), ECDSA P-256/SHA-256/DER, empty `prev_entry_hash` for the first entry.
- **Per-project customization:** additive fields and new `operation_type` values.
- **Specialization-contract naming:** `CONTRACT-<ID>-<REPO>.{MAJOR}.{MINOR}`.
- **Candidate adopting repos:** Data Harbor (PoC 2).

## Implementing Files

- `lib/hashchain/hashchain.go` — `Receipt` struct + `MarshalReceipt`
- `service/kas/kas.proto` — `KASReceiptEnvelope` transport message, `KASReceipt` schema message, `KeyAccessRewrapResult.receipt_envelope` field
- `service/kas/access/rewrap.go` — dual-writes envelope to the typed field and `X-KAS-Receipt`
- `service/trust/logging_key_manager.go` — `ReceiptEnvelope` (structured) + `AppendReceiptEnvelope`
- `service/kas/kas.go` — well-known key publication
- `sdk/verify_kas_receipt.go` — `VerifyRewrapReceipt` (typed-first, metadata fallback) + `VerifyKASReceipt`

## Test Requirements

- [ ] Round-trip: `MarshalReceipt` → base64url → decode → `VerifySignature` succeeds
- [ ] Producer envelope decodes to `{receipt, signature}` with base64url inner fields
- [ ] `tdf_policy_hash` computed by producer equals SDK recomputation over the same policy body
- [ ] Injected value lives under `X-KAS-Receipt` and coexists with `X-Required-Obligations`
- [ ] Typed field: the receipt is readable and verifiable from `KeyAccessRewrapResult.receipt_envelope`
- [ ] Dual-write: typed field and `X-KAS-Receipt` are both present and verify to the same receipt
- [ ] Backward compatibility: a consumer ignoring metadata is unaffected; a verifier falls back to metadata when the typed field is absent (older KAS)

## Change History

| Version | Date | Change | Migration |
|---------|------|--------|-----------|
| 1.0 | 2026-07-20 | Initial contract | — |
| 1.0 | 2026-07-22 | Add `INDETERMINATE` to the `decision` enum (additive value; existing receipts/signatures unaffected) | none |
| 1.0 | 2026-07-27 | Add `kas_url` field (appended last) so receipts are self-locating. Additive: only affects newly produced receipts; existing signatures/verification are unchanged, and a verifier tolerates its absence (empty string). Roll into the 1.1 documentation bump noted under Future evolution. | none |
| 1.0 | 2026-07-28 | Add a typed proto transport: `KASReceiptEnvelope` message and `KeyAccessRewrapResult.receipt_envelope` field 6, dual-written with the legacy `X-KAS-Receipt` metadata entry (retained). Additive/non-breaking — no existing proto field changed and the **signed receipt schema/bytes are unchanged**, so all existing signatures stay valid. Verifiers prefer the typed field, fall back to metadata. Roll into the 1.1 documentation bump. | none — clients on the metadata carriage keep working |
