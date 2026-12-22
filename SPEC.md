# Human oversight protocol 0.2

The local policy digest is lowercase SHA-256 over the JCS representation of Policy fields with sorted reviewer DIDs. The signed pending proposal carries the wire version, policy digest and complete JSON request, and `action_type_label: "oversight_proposal"`, which ARP requires of category `other`. A proposal with any other label is rejected. A proposal signed without the label, as before 0.4, is not a valid ARP receipt under sm-arp 0.8 and later and is rejected at stage `receipt`. A completed decision receipt binds the proposal's ARP chain_link, policy digest, decision and expiry. Both receipts bind the principal. The proposal issuer must be the configured agent and the decision issuer an eligible reviewer.

A vote is standard base64 Ed25519 over the ASCII purpose sm-oversight/0.2/vote, a single zero byte, and the JCS object with decision_digest (the full signed decision chain_link) and signer (the reviewer's DID). Votes travel outside both receipts. The verifier requires distinct enrolled keys, a positive threshold, and proposal issuance <= decision issuance <= trusted time < expiry. Only approve admits preflight. The final request must reproduce the committed arguments. Each operation version defines its own material fields and units.

The SQLite reference executor serializes withdrawal and reservation, using the signed proposal digest as its unique key. Approval by another panel member for the same proposal cannot spend it again. Preflight is stateless. A successful reservation supplies the provider idempotency key. A signed executor outcome binds the request digest and both receipt links. Historical verification requires an independently trusted reservation time and policy snapshot.

## Post-quantum signatures (optional, since 0.4)

Every signed record keeps its Ed25519 signature. A record MAY also carry one or more ML-DSA signatures (FIPS 204; `ml-dsa-44`, `ml-dsa-65`, `ml-dsa-87`; `ml-dsa-65` recommended) in a container that follows the hybrid profile `sm-signing/hybrid/v1`:

```json
{"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}]}
```

`kid` is `sha256:` and the lowercase hex SHA-256 of the raw ML-DSA public key. `sig` is padded standard base64 of the raw signature. `pub` is OPTIONAL: multibase base58btc of the multicodec (`0x1210`, `0x1211`, `0x1212`) followed by the raw key. Identities stay Ed25519 `did:key` values; the ML-DSA key is never an identity. Issuers pass `pq_signer` (one ML-DSA signer or several) and `include_pq_pub`; without `pq_signer` every record is byte-for-byte what 0.3 produced. The implementation of the profile is the optional `pq` extra (`sm-signing[pq]>=0.3.1` from PyPI).

### Carriers

| Record | Carrier | Ed25519 covers the container |
| --- | --- | --- |
| proposal, decision, executor outcome, approve / deny / escalate gesture, executed action (ARP receipts) | `extensions["stellarminds.ai.hybrid_signatures"]` | yes |
| vote (exact path) | member `hybrid_signatures` of the vote object | no |
| witness (legacy quorum) | `witness_pq[witness_did]`, a map carried next to the gesture | no |

**Receipts** carry the container at their sanctioned extension point, inside the issuer-signed body. Signing is nested. (1) The container is put in place with entries holding `alg`, `kid` and `pub` but no `sig`. (2) Each ML-DSA key signs `"sm-signing/hybrid/v1" || 0x00 || C`, where `C = sm_arp.canonical_bytes(receipt, include_signature=False)` computed with every entry's `sig` absent. (3) The `sig` values are filled in. (4) The Ed25519 `signature` is computed as for any receipt, over a body that now includes the full container. Removing or altering the container breaks the Ed25519 signature, and a verifier that does not know the container sees a valid receipt with one more extension. Witnesses sign the issuer-signed bytes (§4), which therefore include the gesture's container.

**Votes and witness entries** have no extension point: their Ed25519 signature is over fixed bytes (the vote bytes defined above; the witness bytes of §4), and changing those bytes would make every 0.3 verifier reject the vote. The container therefore travels next to the Ed25519 signature: for a vote as its member `hybrid_signatures`; for a witness in `witness_pq`, a map from witness DID to container that the holder keeps and passes next to the gesture, because the ARP witness entry admits only `witness_did` and `signature` and sm-arp 0.8 and later reject a gesture whose entry carries anything else. `add_witness(..., pq_signer=..., witness_pq=...)` writes into that map and raises `ValueError` when `pq_signer` is given without it. `verify_quorum` and `inspect_legacy` take `witness_pq`. A gesture written with the container inside its witness entry (development builds before this layout) is still read: the verifiers lift the member out before the receipt check, which changes no signature, since the witness list is outside the issuer's byte commitment and the container does not sign the entry. A container passed in `witness_pq` wins over one found in the entry. Each ML-DSA key signs `"sm-signing/hybrid/v1" || 0x00 || C`, where

```
C = "sm-oversight/hybrid-cosignature/v1" || 0x00 || JCS({
      "hybrid_signatures": <container without any sig>,
      "message_digest": "sha256:" || hex(SHA-256(M)),
      "role": "vote" | "witness",
      "signer": <the vote's signer / the witness_did>})
```

and `M` is exactly what the Ed25519 co-signature signs. Role and signer are named, so a post-quantum co-signature cannot move between a vote and a witness or between reviewers. The consequence of this carrier, stated plainly: the Ed25519 signature does not cover the container, so anyone holding the record can remove it (leaving a valid classical vote) or replace it. Under `auto` a removed container gives `not-checked` / `no-container`; under `pq-required`, or for a pinned signer, the vote is rejected (or, for a witness, not counted). For the same reason a co-signature's own `pub` is never used to decide anything and is never pinned, whatever `pq_trust_inline_pub` says: its key must come from the resolver (a key the resolver holds for that signer) or an existing pin, and a key named only by `pub` gives `not-checked` / `key-untrusted`. `pq_trust_inline_pub` applies to receipts only.

**Why a sidecar, not the nested container of the hybrid profile.** The profile places the container inside the signed body. For votes and witness entries this version deliberately does not, for three reasons. Verifiers of 0.3 check a vote over fixed bytes and would reject a vote whose bytes nested a container, and a witness's bytes are fixed by ARP. Under `pq-required` with keys the verifier trusts, a sidecar protects as well as nesting against an attacker who can forge Ed25519: `C` names the role, the signer and the digest of the exact Ed25519 message, which binds the decision's full signed body, so that attacker cannot produce a counted vote without the reviewer's ML-DSA key. What the sidecar gives up is protection against ordinary holders of the record: anyone can strip it, which only downgrades the reported status (from `verified` to `not-checked` under `auto`; `pq-required` or a pin rejects), or replace it, which only causes a rejection, no worse than deleting the vote. A versioned v2 vote format could nest the container later; verifiers would have to accept it before issuers emit it.

### Verification

Verifiers take `pq_policy` (default `auto`), `pq_key_resolver`, `pq_binding_store`, `pq_trust_inline_pub` (default false) and `pq_pin_new` (default false). The Ed25519 signature of a record is always checked first and must verify under every policy; the post-quantum check runs only after it.

- `classical` ignores every container, resolver and store.
- `auto` checks a container that can be checked (the extra is installed and a key is available). A wrong signature, a `kid` that does not match the key, a `pub` that differs from the resolver's key, a malformed container or an unknown `alg` rejects. A container that cannot be checked leaves the record accepted on Ed25519 with `not-checked` and the reason.
- `pq-required` requires a container in every record, no failing entry, and at least one entry verified under a key the verifier trusts (resolver or pin; a receipt's own `pub` only with `pq_trust_inline_pub`). A missing container, a missing key and a missing extra all reject.

**Keys are trusted per signer.** The resolver is called as `resolver(signer_did, alg, kid)`, where `signer_did` is the Ed25519 identity that signed the record being checked: the receipt's `issuer_did`, the vote's `signer`, the witness's `witness_did`. It MUST answer only with a key it holds for that signer; a key trusted for one reviewer never verifies a record of another. The resolver is asked for every entry and its key wins over `pub`. `pq_issuer_key_resolver({did: [multibase key, ...]})` builds the simplest correct resolver from the map the other libraries of the suite take (each key written as a container's `pub` is); `issuer_key_resolver({did: raw key bytes})` builds the same kind from one raw key per signer. Both refuse, when the resolver is built, a value that is `None`, an empty list or not an ML-DSA public key. Each reviewer MUST have an ML-DSA key of their own: quorum counts distinct Ed25519 identities, so one ML-DSA key configured for two reviewers lets whoever holds it act as both once Ed25519 can be forged.

**Unknown keys.** When a resolver is given and has no key for the signer of a receipt, the receipt's own `pub` is not used in its place: `auto` reports `not-checked` / `key-untrusted`, `pq-required` rejects, unless `pq_trust_inline_pub=True`.

**Trust on first use needs a resolver that can say "enrolled".** Trust on first use applies only to a signer the verifier has no key for and no pin. A resolver that returns `None` for an enrolled signer's unknown `kid` cannot be told apart from one that has never heard of the signer, and the opt-in would then let a receipt's own `pub` stand in for the enrolled key (accepted, counted under `pq-required`, pinned with `pq_pin_new`). So `pq_trust_inline_pub=True` together with a resolver is honoured only when the resolver is marked issuer-aware: its attribute `__sm_pq_issuer_aware__` is `True`. `pq_issuer_key_resolver` and `issuer_key_resolver` set it: for a listed signer they answer with the key held for that `kid`, or otherwise with one of that signer's own keys (so the entry fails `kid-mismatch`, and the record is rejected under `auto` as under `pq-required`), never `None` and never another signer's key. A caller may set the attribute on a resolver of their own that follows the same rule. Any other resolver combined with the opt-in raises `ValueError` when the verifier (or `Executor`) is called. The same refusal applies to a `PQContext` built directly, and any truthy value of the switch counts as the opt-in. The marker travels with the function object: `functools.partial`, a lambda and a bound method that wrap a marked resolver do not carry it, so the call raises; `functools.wraps`, `update_wrapper` and `lru_cache` copy it, so a wrapper built that way must keep the contract (never return `None` for a signer it holds keys for, never swallow an error that says so) or must not keep the marker. The opt-in without a resolver is unchanged. `pq_verified` is `True` only when every record's key came from the resolver or a pin; when the weakest key source is `inline` it is `None` and `status_line` says so, while `pq_status` still says `verified`.

**Pins.** A binding store is read under the same signer identity, never written unless `pq_pin_new=True`. A signer with a pin needs a verified signature from the pinned key under `auto` as well. With `pq_pin_new`, only a key from the resolver or an existing pin is pinned; a receipt key named only by its own `pub` is pinned only with `pq_trust_inline_pub=True` (trust on first use, the verifier's explicit choice), and a co-signature key named only by `pub` is never pinned. Pins are staged and written only after every check of the whole verification has accepted, all or none: every staged signer is checked against the store before the first write, and commits within one process are serialised. `Executor.reserve` writes them after the reservation row, inside its transaction: a pin conflict rolls the row back, and a failed row write leaves no pin. A rejected verification never leaves a pin. One case is outside this package's control: the binding store protocol cannot remove a pin, so if other code pins one of the same signers to a different key between the check and the write, the verdict is rejected and the pins already written for the other signers stay (each is a key that verified for its own signer).

**Every path gets the policy.** One set of arguments is applied, unchanged, to every record a verdict rests on:

| Entry point | Records checked, in order |
| --- | --- |
| `exact.preflight` | proposal, decision, each vote |
| `exact.inspect_outcome` | as `preflight`, then the outcome |
| `executor.Executor(...)` / `reserve` | as `preflight` (arguments given to the constructor) |
| `owner.review` / `review_report`, `python -m sm_oversight.owner --pq-policy --pq-keys` | proposal (and the panel bundle with `--cosign`) |
| `verify_quorum` | gesture, each counted witness |
| `verify.inspect_legacy` | gesture (which is also the grant of the authority stage), executed action, each counted witness |

A rejection is stage `pq_signature`. On the legacy path it follows stage `receipt` (gesture) and stage `signature` (executed action); a witness whose entry the policy rejects is not counted, like one whose Ed25519 signature fails. Every verify function returns a rejection (stage `evidence` for a malformed record) and never raises for hostile input; it raises only for argument errors (an unknown policy, a non-bool switch, `pq_pin_new` without a store, a switch with `classical`). A `did:key` longer than 64 characters is refused before it is decoded.

**Result.** `OversightResult` and `QuorumResult` report, separately from `ok`: `pq_present` (some record carries a container), `pq_status` (`verified` only when every record's post-quantum signature verified; `failed`; or `not-checked`), `pq_reason`, `pq_detail`, `pq_key_source` (`resolver` / `pinned` / `inline`; for `verified` the weakest) and `pq_checks` (one `PQCheck` per record). `QuorumResult.pq_rejected_witnesses` counts witnesses the policy excluded. A rejected verdict is never reported `verified`: when every record checked before the rejection verified, `pq_status` is `not-checked` with `pq_reason` `verdict-rejected` (the per-record results stay in `pq_checks`), and `status_line` begins "verdict REJECTED". `not-checked` is never reported as verified; `sm_oversight.pq.status_line` prints "post-quantum signature present, NOT checked" and the reason for it.

**Without the extra** the package imports and behaves as before. A record with a container is accepted on Ed25519 under `auto` (`not-checked` / `backend-unavailable`), rejected under `pq-required`, and rejected for a pinned signer. Issuing with `pq_signer` raises `PQUnavailableError`.

### Older verifiers

Measured against sm-oversight 0.3.0 (a frozen copy of its verification code runs in the test suite) and the independent JavaScript verifier (`conformance/verify-booking.mjs`). The JavaScript verifier accepts both booking vectors: it does not look at the extra receipt extension or the extra vote member, and it rejects a receipt whose container was removed (its Ed25519 signature fails). A vote whose `hybrid_signatures` was removed, or a witness whose `witness_pq` entry is missing, is accepted by any verifier that does not ask for it; only `pq-required` or a pin notices.

sm-oversight 0.3.0, run on sm-arp 0.8 or later, no longer accepts current records, with or without post-quantum signatures: it compares a proposal's payload without the `action_type_label` that sm-arp now requires (stage `intent`), and it checks a reviewer-issued approval without naming the reviewer as a trusted grant issuer, which sm-arp 0.6.1 and later require (stage `authority` of `inspect_legacy`). Its quorum check still counts the witnesses. Records signed by 0.3.0 or earlier carry an unlabelled proposal, which sm-arp 0.8 and later refuse as a receipt; they can be inspected only with the sm-arp they were written against. `conformance/booking-0.2.json` keeps such a record, byte for byte.

### Limitations

- Once Ed25519 can be forged, the binding between a reviewer's `did:key` and an ML-DSA key is only as good as the record of it made before that point. Configure trusted keys in the resolver, or pin them (`pq_binding_store`), early; `pq-required` without either rejects every record.
- A receipt's `pub` is covered by Ed25519, so under `auto` it is an Ed25519-vouched key (`inline`); against an attacker who can forge Ed25519 only `resolver` or `pinned` means anything.
- Co-signature containers are not covered by Ed25519 (above).
- SHA-256 (policy digest, `chain_link`, `kid`, the co-signature message digest) is unchanged and out of scope.
- The owner terminal checks post-quantum signatures but does not create them. With `--pq-policy pq-required` it checks the proposal and panel bundle and then stops without signing, saying why: an Ed25519-only decision or vote could never pass an executor that requires post-quantum signatures.
- sm-arp 0.5 and later run a post-quantum check of their own inside `verify_receipt`, `verify_signature` and `verify_authority_chain`. This package calls them with `pq_policy="classical"` (`sm_oversight.pq.ARP_PQ_POLICY`), so the caller's `pq_policy`, resolver and pins are the only post-quantum policy applied, once, to every record.

Vectors: `conformance/booking.json` (exact path, Ed25519 only), `conformance/pq/booking-hybrid.json` (exact path, every record hybrid, one vote and the decision without `pub`) and `conformance/pq/legacy-hybrid.json` (hybrid gesture and action, two hybrid witnesses whose containers are in its `witness_pq`, and one Ed25519-only witness). The post-quantum vectors list the trusted keys as `pq_keys` (`{signer did: multibase key}`). `conformance/pq/generate.py` regenerates all three, byte for byte.

## Legacy 0.1 wire reference

The following historical specification documents the old format. Its acceptance stages apply only to archived records and are implemented by `sm_oversight.verify.inspect_legacy`. The 0.1 entry point `verify_oversight` is deprecated and denies new execution unconditionally (§5). Since 0.3 the witness entry key is `witness_did` (ARP §5) and the bytes a witness signs are the issuer-signed bytes as computed by `sm_arp.canonical_bytes(gesture, include_signature=False)` — one rule shared with the issuer signature, the chain link and VRP corroboration (sm-arp ≥ 0.4), so appending a witness never invalidates the issuer signature.

# Human Oversight Protocol (sm-oversight) — Working Draft

**Version (wire):** `sm-oversight/0.1`
**Status:** Working Draft. Reviewable, not yet frozen.
**Last updated:** 2026-06-07

> **Source of truth.** When a runtime disagrees with this specification, the runtime
> is wrong by definition. Conformance is verified mechanically by the test suite.

> **Conformance language.** RFC 2119 keywords (**MUST**, **SHOULD**, **MAY**).

---

## 1. Scope and non-goals

### 1.1 Scope
The oversight **gesture** (approve / deny / escalate) as an ARP receipt, the **M-of-N
quorum** over a gesture, and the **gate** that confirms an executed action was
human-approved.

### 1.2 Non-goals
The receipt format + authority chain (ARP), the reviewer UI, and escalation routing
are out of scope. sm-oversight composes ARP and records/verifies the gesture.

## 2. Relationship to other specifications
- **ARP** — gestures are ARP receipts; an approval is an `authority_granted` receipt
  and the executed action's `granted_by_receipt_id` references it, so
  `verify_authority_chain` enforces approval.
- **EU AI Act Art. 14** — the protocol produces the signed, auditable human-oversight
  record the regulation calls for.

## 3. Gestures
A gesture is a signed ARP receipt issued by a human reviewer, carrying
`action.machine_payload.oversight = {decision, reviews_receipt_id, reviewers}`.

- **approve** — category `authority_granted`. `machine_payload.granted_scope` MUST be
  `[reviewed action category]`, `granted_to_did` MUST be the agent, with a
  `grant_expires_at`. `oversight.decision` = `"approved"`.
- **deny / escalate** — category `decision_made`, `oversight.decision` =
  `"denied"` / `"escalated"`.

`reviews_receipt_id` MUST reference the proposed action receipt under review.

`grant_expires_at` MUST be an RFC 3339 timestamp carrying a UTC offset;
`build_oversight_approval` rejects anything else (`ValueError`) because
`sm_arp.verify_authority_chain` fails a grant whose expiry does not parse.

`oversight.reviewers` is informational metadata asserted by the issuer — who was
asked to review. Nothing verifies it and nobody listed in it has signed anything.
Quorum is computed over `evidence.witness_signatures` only (§4).

> **Note:** the gesture issuer's own receipt `signature` is NOT read as a quorum
> vote. A reviewer who builds the gesture MUST also `add_witness` themselves to be
> counted — quorum counts only distinct trusted witness DIDs in
> `evidence.witness_signatures`. Because witnesses sign the issuer-signed bytes
> (§4), the issuer's `add_witness` entry is byte-identical to their receipt
> signature (Ed25519 is deterministic); either way the issuer is one trusted
> reviewer counted once under their own DID, and the signature verifies under no
> other DID.

## 4. M-of-N quorum
A panel co-signs the gesture as `evidence.witness_signatures`, a list of
`{witness_did, signature}` — the ARP §5 witness entry, so an entry produced by
`sm_arp.vrp.cosign_receipt` is a quorum vote and an entry produced by `add_witness`
corroborates under `sm_arp.vrp.is_corroborated` when the witness is the receipt's
counterparty. Writers MUST emit `witness_did`. Readers MUST also accept the
pre-0.3 key `signer_did`; when both are present `witness_did` wins (the precedence
`sm_arp.vrp` applies).

Each signature is Ed25519 over `sm_arp.canonical_bytes(gesture,
include_signature=False)`: the gesture's RFC 8785 (JCS) canonical bytes EXCLUDING
the receipt `signature` and the `evidence.witness_signatures` list (an `evidence`
object emptied by that removal is dropped). These are exactly the bytes the issuer
signed, so adding a witness changes neither what earlier witnesses signed nor the
issuer signature nor `chain_link`. Implementations MUST NOT restate this rule; they
call sm-arp.

`verify_quorum(gesture, m, trusted)` MUST first require `1 ≤ m ≤ |trusted|` and
then that `sm_arp.verify_receipt(gesture)` (strict) accepts the gesture — a gesture
whose own issuer signature does not verify is rejected at stage `receipt` however
many witnesses it carries. It MUST then count only DISTINCT witness DIDs that are
in `trusted` and whose signature verifies over the bytes above, and pass iff the
count ≥ `m`. Since 0.4 a witness MAY have a post-quantum co-signature, carried
next to the gesture in `witness_pq`, and a witness whose co-signature the
post-quantum policy rejects is not counted (see "Post-quantum signatures").

**Ed25519 keys that identify nobody (0.4.0).** A verifier MUST refuse an Ed25519
public key that encodes a point of small order (any of its encodings) or is not
canonically encoded (`y ≥ p`, RFC 8032 §5.1.3), wherever it meets one: a witness, a
vote signer, a reviewer in a `Policy`, and the issuer of a gesture, proposal,
decision, executed action or outcome. Nobody holds the private key of such a point,
and under the neutral point a single signature verifies every message. A witness
or vote under one is not counted; a receipt issued under one is rejected at stage
`receipt` (or `evidence` for an outcome); a `Policy` naming one as a reviewer raises
`ValueError`.

## 5. The gate — historical inspection only
Category-level approval is not permission to execute. The permission-granting path
is the 0.2 exact-action protocol above: `sm_oversight.exact.preflight` authenticates
the exact request and `sm_oversight.executor.Executor.reserve` spends the approval
once. The 0.1 gate algorithm survives as
`sm_oversight.verify.inspect_legacy(action, approval, required_m, trusted_reviewers)`,
whose accepting result is `stage == "legacy"` and MUST be read as evidence about an
archived record, never as authorization. It MUST, in order (reject at first failure
with the named stage):

1. **receipt** — `sm_arp.verify_receipt(approval)` (strict) MUST accept the gesture:
   its own issuer signature verifies. Witnesses co-sign the issuer-signed body, so a
   gesture whose issuer signature is garbage is rejected before any witness counts.
2. **issuer** — `approval.issuer_did` MUST be in `trusted_reviewers`.
3. **signature** — the executed `action`'s own issuer signature MUST verify.
4. **not_approved** — `approval.oversight.decision` MUST be `"approved"` and it MUST
   carry a `reviews_receipt_id`.
5. **reviews_mismatch** — `action.granted_by_receipt_id` MUST equal `approval.receipt_id`.
6. **quorum** — `verify_quorum(approval, required_m, trusted_reviewers)` MUST pass
   (a `receipt` failure there is reported under its own stage).
7. **authority** — `verify_authority_chain(action, {approval.receipt_id: approval})`
   MUST pass (grant signature authenticated, scope covers the action category, not
   expired, grantee = the agent, principal matches). The approval is issued by a
   reviewer, not the principal, so the call names its issuer, already required to
   be a trusted reviewer at stage **issuer**, as the one trusted grant issuer
   (`trusted_grant_issuers`, sm-arp 0.6.1 and later).

Since 0.4 a stage **pq_signature** follows stage 1 (the gesture's post-quantum
signature) and stage 3 (the executed action's), and stage 6 applies the same
post-quantum policy to each witness. See "Post-quantum signatures" above.

`verify_oversight(action, approval, required_m, trusted_reviewers)` is the
deprecated 0.1 entry point. It implements no algorithm: it MUST emit a
`DeprecationWarning` and return `ok=False, stage="legacy_denied"` unconditionally,
so a caller still wired to it fails closed. It is kept through 0.x and removed in
1.0; migrate to the exact path.

## 6. Conformance
A conformant implementation passes the suite under `tests/`. Every guarantee has a
happy-path test and every rejection stage a hostile-path test.

## 7. Versioning
SemVer. The gesture shape, quorum rule, and gate ordering are frozen **within a major**
once one exists — under 0.x (the current Working Draft) they may still change with the
spec.

## 8. References
- ARP (sm-arp) — receipts + authority chain. RFC 8785 — JCS.
- FIPS 204 — ML-DSA. Hybrid profile `sm-signing/hybrid/v1` (the `sm-signing` package on PyPI).
- EU AI Act, Article 14 (human oversight).
