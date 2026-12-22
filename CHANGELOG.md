# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/) and this project adheres to
[Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed
- **Proposals carry `machine_payload.action_type_label`** (`"oversight_proposal"`,
  `exact.PROPOSAL_LABEL`). ARP requires it of category `other` (ARP §4.3), and
  sm-arp 0.8.0 and later reject a proposal without it, at issue and at
  verification. `preflight` and the owner terminal accept a proposal with this
  label; any other label, or none, is rejected. A proposal is therefore no longer
  byte-for-byte what 0.3.0 produced, and a 0.3.0 verifier rejects a labelled one.
  Decisions, votes and outcomes are unchanged.
- **Requires sm-arp `>=0.8.0,<0.10`** (was `>=0.4.0,<0.5`).
- **A witness's post-quantum co-signature travels next to the gesture**, in
  `witness_pq` (a map from witness DID to container), not as a `hybrid_signatures`
  member of its witness entry: ARP's witness entry is `{witness_did, signature}`
  and sm-arp 0.8 rejects any other member. `add_witness(..., pq_signer=...)` now
  needs `witness_pq=` and raises `ValueError` without it; `verify_quorum` and
  `inspect_legacy` take `witness_pq`. A gesture with the container inside its
  entry is still read (`quorum.detach_witness_pq`, `quorum.with_witness_pq`); a
  container passed in `witness_pq` wins. The co-signature bytes are unchanged.
- **`inspect_legacy` passes the approval's issuer as `trusted_grant_issuers`** to
  `verify_authority_chain`. sm-arp 0.6.1 and later admit a grant not issued by the
  principal only from a trusted issuer; the issuer is already required to be a
  trusted reviewer (stage `issuer`).
- **sm-arp's own post-quantum check is turned off where this package calls it**
  (`pq_policy="classical"`, `pq.ARP_PQ_POLICY`), so the caller's `pq_policy`,
  resolver and pins stay the only post-quantum policy applied.
- **Vectors.** `conformance/booking.json` is regenerated (labelled proposal) and is
  now written by `conformance/pq/generate.py`; the 0.2 vector is kept, byte for
  byte, as `conformance/booking-0.2.json`. The post-quantum vectors are regenerated
  with labelled proposals, and `legacy-hybrid.json` carries `witness_pq`.

### Compatibility
- Records written by 0.3.0 and earlier carry an unlabelled proposal, which sm-arp
  0.8 and later reject as a receipt: `preflight` and `inspect_outcome` refuse them
  at stage `receipt`. Inspect them with the sm-arp they were written against.
- sm-oversight 0.3.0, run on sm-arp 0.8 or later, rejects the records this version
  writes: a labelled proposal at stage `intent`, a reviewer-issued approval at
  stage `authority`. Its quorum check still counts the witnesses.

## [0.4.0] — unreleased

Optional post-quantum signatures. Additive: without `pq_signer` every record is
byte-for-byte what 0.3.0 produced, defaults are unchanged, and the package imports
and behaves as before without the new extra.

### Added
- Extra `pq = ["sm-signing[pq]>=0.3.1"]` and module `sm_oversight.pq`: ML-DSA
  (FIPS 204) signatures next to Ed25519, hybrid profile `sm-signing/hybrid/v1`.
- Issuing: `pq_signer` and `include_pq_pub` on `propose`, `decide`,
  `record_outcome`, `vote`, `build_oversight_approval`, `build_oversight_decision`
  and `add_witness`. Receipts carry the container in
  `extensions["stellarminds.ai.hybrid_signatures"]` (nested: the Ed25519 signature
  covers it); votes and witness entries carry it as the member `hybrid_signatures`
  (not covered by Ed25519; their key must come from a resolver or a pin).
- Verifying: `pq_policy` (`classical` / `auto` (default) / `pq-required`),
  `pq_key_resolver(signer_did, alg, kid)` (keys are trusted per signer),
  `pq_binding_store`, `pq_trust_inline_pub`, `pq_pin_new` on `exact.preflight`,
  `exact.inspect_outcome`, `executor.Executor`, `owner.review` / `review_report`,
  `verify_quorum` and `verify.inspect_legacy`; the same settings reach every
  record a verdict rests on. Pins are written only after the whole verification
  accepted. New stage `pq_signature`.
- Result fields `pq_present`, `pq_status`, `pq_reason`, `pq_detail`,
  `pq_key_source`, `pq_checks` (excluded from `==`); `QuorumResult.pq_rejected_witnesses`.
- Owner terminal: `--pq-policy` and `--pq-keys`, and a printed post-quantum status
  that never says verified for a signature that was not checked.
- `exact.check_bundle`, `quorum.check_quorum`: the verification steps without
  writing pins, for callers with further checks.
- Vectors `conformance/pq/booking-hybrid.json`, `conformance/pq/legacy-hybrid.json`
  and their generator; the JavaScript verifier also checks the hybrid booking vector.
- Tests: forgeries (tampered, stripped, swapped and moved post-quantum
  signatures, wrong key for `kid`, unknown `alg`, malformed containers, missing
  backend), issuer-aware keys, pin-last, policy on every path, byte-identical
  default output against a frozen copy of the 0.3.0 code, and that 0.3.0's
  verifier accepts the new vectors.

### Fixed (deep verification against independent references)
- **Ed25519 keys that identify nobody are refused** (SPEC §4). A witness, a vote
  signer, a `Policy` reviewer, or the issuer of a gesture, proposal, decision,
  executed action or outcome could use a key that encodes a point of small order,
  or a non-canonical encoding (`y ≥ p`). Under the neutral point, one constant
  signature verified every message, so a `trusted` set or `Policy` that named such
  a key counted a vote nobody made. The check is local (`sm_oversight.keys`,
  standard library only). `bounded_issuer` now also refuses such an issuer, and the
  stage `receipt` detail reads `issuer_did unusable`.

### Changed
- `verify_quorum` and `inspect_legacy` return stage `evidence` for a malformed
  gesture or approval instead of raising, and every verifier refuses a `did:key`
  longer than 64 characters before decoding it.
- CI installs the `pq` extra and fails if it is missing; a second job runs the
  suite without it.
- The sm-arp dependency is capped: `sm-arp>=0.4.0,<0.5`. sm-arp 0.5 runs a
  post-quantum check of its own inside the verifiers this package calls, so the
  caller's `pq_policy` would not be the only one applied. Support for sm-arp 0.5
  comes in a later release.
- `Executor.reserve` returns a rejection (stage `evidence`) for deeply nested
  `outgoing` instead of raising `RecursionError`.
- The owner terminal ends with a message, not a traceback, for a rejected
  proposal or a bad `--pq-keys` file, and under `--pq-policy pq-required` it
  checks and then stops without signing, saying why (it signs with Ed25519 only).
- **Trust on first use needs an issuer-aware resolver** (a tightening of an
  opt-in path). `pq_trust_inline_pub=True` together with a `pq_key_resolver`
  raises `ValueError` unless the resolver carries `__sm_pq_issuer_aware__ = True`
  (`PQ_ISSUER_AWARE_MARKER`). A resolver that returned `None` for an enrolled
  signer's unknown `kid` let a receipt's own `pub` stand in for the enrolled key:
  accepted, counted under `pq-required`, and pinned with `pq_pin_new`.
  `pq_issuer_key_resolver({did: [multibase ML-DSA key, ...]})` takes the map the
  other libraries of the suite take, and `issuer_key_resolver({did: raw key bytes})`
  takes one raw key per signer; both set the marker, and both refuse, when the
  resolver is built, a value that is `None`, an empty list or not an ML-DSA public
  key (a listed signer must never get `None`). A `PQContext` built directly applies
  the same refusal, and any truthy switch counts. `is_issuer_aware` is exported
  from the package. The opt-in without a resolver is unchanged, and so is every
  verdict on the default path.
- `OversightResult.pq_verified` is `None` when the weakest key source is `inline`
  (a key only a record itself carries), and `status_line` says it is not a
  trusted key; `pq_status` still says `verified`. Stored vectors are
  byte-identical, and no vector configuration changed (none combines a resolver
  with `pq_trust_inline_pub`).

### Security
- A vote's or witness entry's own `pub` is never trusted and never pinned, whatever
  `pq_trust_inline_pub` says; `pq_trust_inline_pub` applies to receipts only.
  (Found in review before release: with it, anyone relaying a vote could attach a
  sidecar of their own that passed `pq-required` and, with `pq_pin_new`, was pinned
  to the reviewer.)
- `pq_pin_new` pins a receipt key named only by its own `pub` only with
  `pq_trust_inline_pub=True`. When a resolver is given and has no key for a
  receipt's signer, the receipt's `pub` is not used instead (`key-untrusted`).
- Pins are all or none: every staged signer is checked before the first write,
  commits are serialised within a process, and `Executor.reserve` writes pins after
  the reservation row in the same transaction (a pin conflict rolls the row back;
  a failed row write leaves no pin).
- A rejected verdict never reports `pq_status="verified"`: it reports
  `not-checked` / `verdict-rejected`, and `status_line` says "verdict REJECTED".

## [0.3.0] — 2026-11-11

Audit 2026-11. Requires `sm-arp>=0.4.0`.

### Changed
- `quorum`: the bytes a witness signs are `sm_arp.canonical_bytes(gesture,
  include_signature=False)` — sm-arp's single detached-witness rule — instead of
  a private re-implementation. Witnessing no longer invalidates the issuer
  signature or `chain_link` (that is sm-arp 0.4's change; this release relies on
  it and pins it).
- `add_witness` writes `witness_did` (ARP §5), not `signer_did`. Readers accept
  both; `witness_did` wins when both are present. An `sm_arp.vrp.cosign_receipt`
  entry counts toward quorum and an `add_witness` entry corroborates under
  `sm_arp.vrp.is_corroborated`.
- `verify_quorum` and `verify.inspect_legacy` authenticate the gesture receipt
  first (`sm_arp.verify_receipt`, strict) and reject at stage `receipt` if the
  issuer signature does not verify, however many witnesses it carries.
  `inspect_legacy` also requires the gesture issuer to be a trusted reviewer
  (stage `issuer`), and reports quorum-stage failures under the quorum result's
  own stage.
- `verify_oversight` is deprecated: it still denies unconditionally, now at
  stage `legacy_denied` (was `legacy`) and with a `DeprecationWarning`. SPEC §5
  documents `inspect_legacy` as the historical-inspection algorithm and the
  exact path (`exact.preflight` + `Executor.reserve`) as the only permission.
- `build_oversight_approval` raises `ValueError` for a `grant_expires_at` that is
  not an RFC 3339 timestamp with a UTC offset. `reviewers` is documented as
  issuer-asserted metadata; quorum is over `evidence.witness_signatures` only.
- Dependency: `sm-arp>=0.4.0` (was `>=0.3.2`). CI installs sm-arp from the
  0.4.0 merge commit until 0.4.0 is on PyPI.

### Added
- `quorum.witness_bytes`, `quorum.witness_did`, `quorum.WITNESS_DID`,
  `quorum.LEGACY_WITNESS_DID`.
- Tests: co-signed gesture passes strict `verify_receipt` with unchanged issuer
  signature and chain link; garbage issuer signature + three valid witnesses is
  rejected; tampered payload rejected; untrusted issuer rejected; issuer
  signature cannot be attributed to another reviewer; legacy `signer_did`
  entries still count; VRP interop both ways; expiry validation; `reviewers` is
  not a vote; legacy gate always denies.

### Fixed
- CHANGELOG header typo (`n## 0.2.0`) and ordering.

## [0.2.0]

Add exact requests, detached votes, owner and panel policies, preflight,
durable reservation, withdrawal, outcome verification and a booking example.
Legacy execution callers must migrate and obtain fresh approvals.

## [0.1.0] — 2026-06-07

### Added
- Initial working-draft release of sm-oversight.
