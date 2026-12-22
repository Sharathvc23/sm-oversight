# sm-oversight 0.4

Verify an owner's or review panel's approval for an exact agent request before the executor makes an external change. The executor supplies its own policy, clock and outgoing arguments. The example books a simulated flight with separate owner, agent and airline keys.

Requires `sm-arp>=0.8.0,<0.10`. Install from a pinned Git commit or run `pip install -e '.[dev]'` in a checkout, then `python examples/propose_approve_verify.py`. The example rejects a changed price and a duplicate booking and verifies the signed executor outcome.

## Integration

1. Configure `sm_oversight.exact.Policy` at the resource server. Bind the principal, agent, executor, versioned operation, enrolled reviewer keys, threshold and policy revision. Enroll one key per eligible person. Keep the owner credential outside the agent process in a deployment.
2. Use `propose` for a pending ARP receipt. Render the material request fields directly from its signed payload. Approve, deny, escalate or request changes with `decide`. Reviewers cast explicit detached votes with `vote`.
3. Reconstruct the complete request at the final adapter. Use `Executor.reserve` with that request immediately before dispatch. All workers for one executor use the same durable database. Keep a separate database per trust domain and coordinate failover to prevent split-brain execution.
4. Persist the submitted transition before calling a provider. Send the reservation key as its idempotency key. Reconcile an ambiguous response and record succeeded, failed or unknown. Use `record_outcome` for the signed observation and `inspect_outcome` for audit with trusted evidence of reservation time.
5. Authenticate owner withdrawals in the host before calling the local store. Withdrawal can win before reservation. An operation already submitted requires provider-specific cancellation.

An agent directory can provision an agent listing. Private assistants can use oversight directly. A deployment requiring standing delegation must validate that separately at the final adapter. Request arguments, reviewer activity and provider confirmations belong in access-controlled storage.

## Post-quantum signatures (optional)

Approvals and votes are long-lived evidence. Every record can carry an ML-DSA (FIPS 204) signature next to its Ed25519 signature, so the evidence survives a future break of Ed25519. Install the extra with `pip install -e '.[pq]'` (it adds `sm-signing[pq]>=0.3.1` from PyPI). Nothing changes unless you ask for it: without `pq_signer` every record is byte-for-byte what 0.3 produced, and without the extra the package behaves exactly as before.

```python
from sm_signing import SigAlg, generate_secret, load_signer
from sm_signing import multikey_encode
from sm_oversight import pq_issuer_key_resolver

owner_pq = load_signer(SigAlg.ML_DSA_65, generate_secret(SigAlg.ML_DSA_65))
decision = decide(owner, proposal, policy, decision="approve", expires=expiry, pq_signer=owner_pq)
votes = [vote(owner, decision, pq_signer=owner_pq)]

# Trust each reviewer's ML-DSA key for that reviewer only.
resolver = pq_issuer_key_resolver({
    owner.did: [multikey_encode(owner_pq.alg, owner_pq.public_key_bytes())],
    agent.did: [multikey_encode(agent_pq.alg, agent_pq.public_key_bytes())],
})
result = preflight(proposal, decision, votes, policy, request, at=now,
                   pq_policy="pq-required", pq_key_resolver=resolver)
print(result.ok, result.pq_status, result.pq_reason, result.pq_key_source)
```

- Issuing: `propose`, `decide`, `record_outcome`, `vote`, `build_oversight_approval`, `build_oversight_decision` and `add_witness` take `pq_signer` and `include_pq_pub` (default true; false leaves the 1,952-byte key out, and the verifier then needs a resolver). `add_witness` with `pq_signer` also needs `witness_pq`, a dict it writes the witness's container into; keep it with the gesture and pass it to `verify_quorum` and `inspect_legacy`.
- Verifying: `preflight`, `inspect_outcome`, `Executor(...)`, `owner.review`, `verify_quorum` and `inspect_legacy` take `pq_policy` (`classical`, `auto` (default), `pq-required`), `pq_key_resolver(signer_did, alg, kid)`, `pq_binding_store`, `pq_trust_inline_pub` and `pq_pin_new`. The same settings apply to every record the verdict rests on. The owner terminal takes `--pq-policy` and `--pq-keys keys.json` (`{"<did:key>": "<multibase ML-DSA key>"}`) and prints the post-quantum status.
- Results report the post-quantum outcome separately from `ok`: `pq_present`, `pq_status` (`verified` / `failed` / `not-checked`), `pq_reason`, `pq_key_source`, `pq_checks`. `ok=True` with `not-checked` means the verdict rests on Ed25519 only.
- Receipts carry the container in `extensions`, covered by the Ed25519 signature. Votes carry it as a `hybrid_signatures` member and witnesses in `witness_pq`, beside the gesture; the Ed25519 signature covers neither; their post-quantum key must come from your resolver or a pin (never from the entry's own `pub`, whatever `pq_trust_inline_pub` says), and only `pq-required` (or a pin) notices if it was removed.
- `pq-required` needs keys you trust: a resolver or pinned keys, one ML-DSA key per reviewer. Configure or pin them early; once Ed25519 can be forged, a key binding is only as good as the record of it made before then. `pq_pin_new` pins only keys from the resolver; a receipt's own `pub` is pinned only with `pq_trust_inline_pub=True` (trust on first use), a vote's or witness's never.
- `pq_issuer_key_resolver({did: [multibase ML-DSA key, ...]})` takes one or more keys per signer, written as a container's `pub` is. `sm_oversight.pq.issuer_key_resolver({did: raw key bytes})` takes one raw key per signer. Both check every value when the resolver is built: `None`, an empty list, or anything that is not an ML-DSA public key raises, because a listed signer must never get `None`. Asked about an unknown `kid` of a listed signer, both answer with that signer's own key, so the entry fails `kid-mismatch` and the record is rejected under `auto` as under `pq-required`.
- `pq_trust_inline_pub=True` together with a resolver needs one that can say "this signer is enrolled": both helpers mark theirs; on a resolver of your own, set `__sm_pq_issuer_aware__ = True` once it never returns `None` for a signer it holds keys for. Any other resolver with the switch raises `ValueError`, and so does a `PQContext` built directly with one (any truthy switch counts). The marker is a promise about behaviour: `functools.partial`, a lambda and a bound method that wrap a marked resolver drop it (the call then raises), while `functools.wraps` / `update_wrapper` and `functools.lru_cache` copy it, so such a wrapper must keep the contract (never return `None` for a signer the resolver holds keys for). `pq_verified` is `True` only for keys from your resolver or a pin.
- A rejected verdict is never reported as post-quantum verified (`pq_reason="verdict-rejected"`). The owner terminal signs with Ed25519 only, so under `--pq-policy pq-required` it checks and then stops without signing, and says why.

Verifiers from 0.3, run on sm-arp 0.8 or later, accept none of these records (see Migration). Details, wire layout and limits: [SPEC.md](SPEC.md), "Post-quantum signatures". Vectors: `conformance/pq/`.

## Migration

0.1 stored mutable witnesses inside the signed receipt and accepted category-level authority. Its issuer signature could be reused as a vote, the gate skipped execution-signature authentication, zero was accepted as a threshold, and repeated use was possible. Version 0.2's legacy `verify_oversight` entry point denies execution. Existing downstream callers must migrate to exact approvals and reservation before enabling privileged writes. `sm_oversight.verify.inspect_legacy` inspects old records for historical category evidence. Never use its result as permission. Obtain fresh signatures for outstanding jobs. See [SPEC.md](SPEC.md) and the [release scope](docs/oversight-v02-release-scope.md).

### 0.4

- **sm-arp 0.8 or later is required** (`>=0.8.0,<0.10`). Proposals carry `action_type_label: "oversight_proposal"`, which sm-arp requires of category `other`; a proposal signed without it (0.3 and earlier) is no longer a valid receipt and is rejected at stage `receipt`. Records written by 0.3 and earlier can be inspected only with the sm-arp they were written against; obtain fresh signatures for anything still outstanding. A 0.3 verifier, run on sm-arp 0.8 or later, rejects the records this version writes.
- **A witness's post-quantum co-signature is carried in `witness_pq`**, next to the gesture, not inside the witness entry, which sm-arp admits only as `{witness_did, signature}`. Gestures with the container inside the entry are still read.
- **`inspect_legacy` names the approval's issuer as the trusted grant issuer**, as sm-arp 0.6.1 and later require for a grant not issued by the principal. The issuer is already required to be a trusted reviewer.
- Optional post-quantum signatures (above). Additive: default output, defaults and the existing API are unchanged. New result fields are excluded from `==`. Verification stage `pq_signature` is new, and a malformed gesture or approval passed to `verify_quorum` / `inspect_legacy` now returns stage `evidence` instead of raising.

### 0.3 (audit 2026-11)

- **sm-arp ≥ 0.4.0 is required.** sm-arp 0.4 detaches `evidence.witness_signatures` from every byte commitment, so witnessing a gesture no longer invalidates its issuer signature or moves its `chain_link`. sm-oversight now calls `sm_arp.canonical_bytes(gesture, include_signature=False)` for the bytes a witness signs instead of restating the rule; a 0.2 gesture witnessed against sm-arp < 0.4 may carry an issuer signature that no longer verifies — those records fail `inspect_legacy` at stage `receipt` and need fresh signatures.
- **Gestures are authenticated before votes are counted.** `verify_quorum` and `inspect_legacy` run `sm_arp.verify_receipt` (strict) first and fail at stage `receipt` if the issuer signature does not verify; previously an approval with a garbage issuer signature and enough witnesses passed quorum. `inspect_legacy` also requires the gesture issuer to be a trusted reviewer (stage `issuer`).
- **Witness entries are written as `witness_did`** (the ARP §5 key, what `sm_arp.vrp.cosign_receipt` emits). Entries written by 0.2 with `signer_did` still verify; when both keys are present `witness_did` wins. One witness list now serves quorum and VRP corroboration.
- **`verify_oversight` is deprecated** and still denies unconditionally (stage `legacy_denied`, with a `DeprecationWarning`). It implements no algorithm and is removed in 1.0. Permission is `exact.preflight` + `Executor.reserve`; SPEC §5 now documents `inspect_legacy` as the historical-inspection algorithm.
- **`build_oversight_approval` rejects a `grant_expires_at`** that is not an RFC 3339 timestamp with a UTC offset (`ValueError`) — sm-arp 0.4 fails such grants at verification. `reviewers` is issuer-asserted metadata; quorum is over `evidence.witness_signatures` only.

### Separate owner terminal

Run `python -m sm_oversight.owner proposal.json trusted-policy.json owner.pem --output approval.json` on the owner's device. Use an encrypted Ed25519 PKCS#8 PEM and install the expected policy separately from the requesting agent. The command displays the signed material arguments, checks the enrolled signer and requests an interactive decision. Pass only the resulting evidence to the executor. The local demo uses ephemeral identities; the terminal command supports a separately held persistent key.

Run `node conformance/verify-booking.mjs` for the independent JavaScript check of the booking vector. At HTTP boundaries bound the request body before reading and use `sm_oversight.wire.parse_bundle` to reject duplicate fields, unsafe numbers and excessive nesting. Supply a trusted schema and adapter for your operation. Keep evidence bundles private; the signed request contains the material arguments in cleartext.

### Evidence profiles

| Deployment | Evidence to retain or link locally |
| --- | --- |
| Singapore agentic checkpoints | Operation boundary, policy revision, displayed request and intervention outcome |
| US risk management | Enrolled responsibility, threshold, intervention and reconciliation result |
| EU high-risk AI oversight | Information displayed, available intervention, signed decision and downstream effect |
| Brazilian automated-decision recourse | Private review request and disposition linked to the original case |

These deployment mappings identify evidence a system can collect. Applicability, retention, appeals and legal assessment belong to the deployment.

Panel reviewers can append a detached vote using the same command with --cosign approval.json and a fresh --output filename. Owner decisions include deny, escalate and request_changes. Executor construction requires its enrolled Identity. Call dispatch with the operation, request and provider adapter; the adapter receives the checked bytes. Pre-upgrade reserved rows require reconciliation and fresh approval.

### Upgrading the executor database

Stop every legacy worker that can access the shared SQLite file and drain or reconcile its
reservations before starting the first upgraded worker. Startup migrates the table in place.
Legacy workers use positional inserts and cannot run against the new schema. Reservations
created before migration lack a request digest and require operator reconciliation.
