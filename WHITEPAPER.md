# Human Oversight Protocol (sm-oversight) — Whitepaper

Addresses EU AI Act Art. 14 human oversight as an open protocol over ARP.

## Abstract
Regulators require that a human can oversee high-risk AI — approve, deny, escalate —
but oversight today is a UI gesture that leaves no portable, verifiable trace. When an
agent later acts, there is no cryptographic proof a human approved it, nor that the
required number of humans did. sm-oversight turns each oversight gesture into a signed
ARP receipt and a verifiable chain, so "a human approved this, with quorum" becomes a
checkable fact rather than a log line on someone's server.

## 1. Problem
Human-in-the-loop controls are implemented per-product and per-UI. They produce audit
logs the operator controls, not signed artifacts a third party (regulator, insurer,
downstream agent) can verify. And "human approved" is usually one click by one person —
no notion of an M-of-N panel for consequential actions.

## 2. Design axioms
1. **Oversight is authority.** Approving an action is granting authority for it; reuse
   ARP's authority chain rather than invent a parallel mechanism.
2. **Quorum is cryptographic.** M-of-N is M valid signatures from distinct trusted
   reviewers, not a database flag.
3. **Compose, don't fork.** Ride on existing ARP categories + a machine_payload
   envelope; no change to the receipt wire format.

## 3. The oversight primitive
A gesture is an ARP receipt; an approval doubles as an `authority_granted` grant scoped
to the proposed action. The executed action references the approval; the gate then
composes three checks — reference, quorum, authority — into a single "human-approved?"
verdict. Because approval reuses the authority chain, an ARP 0.2 verifier that requires
authority for high-stakes actions *already* refuses an un-approved high-stakes action.

## 3.1 Long-lived evidence and post-quantum signatures
An approval may have to be shown years after it was given, to an auditor or a court.
Ed25519 signatures are expected to become forgeable by a large quantum computer
(NIST IR 8547 schedules its deprecation), and from then on an Ed25519-only approval
proves nothing. Since 0.4 every oversight record can also carry an ML-DSA signature
(FIPS 204) under the hybrid profile `sm-signing/hybrid/v1`, without changing what
today's verifiers accept.

Threat model, in brief:
- **Forged Ed25519, receipts.** A verifier with `pq-required` and keys it trusts per
  reviewer (a resolver, or pins recorded earlier) rejects a proposal, decision,
  outcome or gesture whose ML-DSA signature does not verify under that reviewer's key.
  A key trusted for one reviewer never verifies another reviewer's record.
- **Forged Ed25519, votes and witnesses.** Their ML-DSA co-signature travels next to
  the Ed25519 signature, which does not cover it. `pq-required` still requires it and
  checks it under the reviewer's trusted key; the co-signature names the role, the
  reviewer and a digest of exactly what the Ed25519 signature signs, so it cannot be
  moved between votes, witnesses or reviewers. A key named only inside the
  co-signature is never trusted or pinned: anyone relaying the record could have put
  it there.
- **Downgrade.** Under `auto` a record without a post-quantum signature is accepted on
  Ed25519 and reported `not-checked`, never `verified`. Removing a receipt's container
  breaks its Ed25519 signature; removing a vote's does not, which is why `pq-required`
  (or a pin, which makes `auto` as strict for that reviewer) is the setting for
  evidence that must outlive Ed25519.
- **Key binding.** Identities stay Ed25519 `did:key` values. Once Ed25519 is
  forgeable, the binding of a reviewer to an ML-DSA key is only as good as the record
  of it made before then: configure or pin the keys early.
- **Missing implementation.** Without the optional extra a container cannot be
  checked; `auto` says so, `pq-required` rejects, and a pinned reviewer is rejected.

## 4. Composition with the portfolio
```
  ARP (receipt + authority chain)
        │
        ├── sm-oversight : approve = authority_granted gesture (M-of-N witnessed)
        │                  executed action.granted_by → the approval
        └── sm-parc      : portable reputation credential (sibling primitive)
```

## 5. Open questions
- First-class `oversight_*` ARP categories (vs the machine_payload envelope).
- Standard escalation routing + reviewer-panel discovery.
- Binding the proposed↔executed receipts more tightly (beyond granted_by).
