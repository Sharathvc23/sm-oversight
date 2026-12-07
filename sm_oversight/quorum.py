"""M-of-N quorum over an oversight gesture via ``evidence.witness_signatures``.

A gesture is signed by its issuing reviewer (the receipt ``signature``); a panel
adds co-signatures as ``evidence.witness_signatures`` — each an Ed25519 signature
over the gesture's canonical bytes EXCLUDING the witness list and the receipt
signature. Those are exactly the bytes the issuer signed: sm-arp >= 0.4 detaches
``evidence.witness_signatures`` from every byte commitment (issuer signature, chain
link, VRP corroboration), so this module reuses ``sm_arp.canonical_bytes`` rather
than restating the rule. One rule means a witness appended later never invalidates
the issuer signature, never moves the chain, and never breaks an earlier witness —
and an entry written here is byte-compatible with one written by
``sm_arp.vrp.cosign_receipt``.

Each entry is ``{"witness_did", "signature"}`` — ``witness_did`` is the ARP §5 key.
Entries written by sm-oversight < 0.3 carry ``signer_did`` instead; both are read.
A verifier first authenticates the gesture itself (``sm_arp.verify_receipt``,
strict), then requires ≥ M valid witness signatures from DISTINCT trusted
reviewers. The issuer's own receipt signature is never a vote.
"""

from __future__ import annotations

import base64
import binascii
from collections.abc import Sequence
from dataclasses import dataclass, replace
from dataclasses import field as dc_field
from typing import TYPE_CHECKING, Any

from cryptography.exceptions import InvalidSignature
from sm_arp import Identity, canonical_bytes, verify_receipt

from .keys import usable_did, verifying_key
from .pq import (
    COSIGNATURE_MEMBER,
    MAX_DID_CHARS,
    PQ_NOT_CHECKED,
    PQ_NOT_EVALUATED,
    ROLE_GESTURE,
    ROLE_WITNESS,
    PQCheck,
    PQContext,
    PQKeyResolver,
    cosignature_container,
)

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

# Exceptions a hostile record can provoke while it is read. Always a rejection.
HOSTILE_INPUT_ERRORS = (
    AttributeError,
    KeyError,
    TypeError,
    ValueError,
    IndexError,
    OverflowError,
    RecursionError,
)

WITNESS_DID = "witness_did"
LEGACY_WITNESS_DID = "signer_did"


def witness_bytes(gesture: dict[str, Any]) -> bytes:
    """The bytes a witness signs: the gesture's issuer-signed body — JCS canonical,
    without ``signature`` and without ``evidence.witness_signatures``. Delegated to
    sm-arp so there is exactly one canonicalization rule."""
    return canonical_bytes(gesture, include_signature=False)


def witness_did(entry: dict[str, Any]) -> object:
    """The DID a witness entry names: ``witness_did`` (ARP §5), falling back to the
    pre-0.3 ``signer_did``. ``witness_did`` wins when both are present — the same
    precedence ``sm_arp.vrp`` applies, so the two readers never disagree."""
    return entry[WITNESS_DID] if WITNESS_DID in entry else entry.get(LEGACY_WITNESS_DID)


def add_witness(
    gesture: dict[str, Any],
    reviewer: Identity,
    *,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> dict[str, Any]:
    """Append ``reviewer``'s witness signature to the gesture (in place).

    The receipt's own ``signature`` is left untouched and keeps verifying: the
    witness list is detached evidence, outside the issuer's byte commitment.

    ``pq_signer`` (an ML-DSA signer from the ``pq`` extra, or several) adds a
    post-quantum co-signature as the entry's ``hybrid_signatures`` member. It is
    NOT covered by the Ed25519 witness signature (that signs fixed bytes with no
    extension point), so a verifier takes its key only from its resolver or a
    pin, never from the entry's own ``pub``. Without ``pq_signer`` the entry is
    byte-for-byte what it always was.
    """
    body = witness_bytes(gesture)
    sig = reviewer.sign(body)
    entry: dict[str, Any] = {
        WITNESS_DID: reviewer.did,
        "signature": base64.b64encode(sig).decode("ascii"),
    }
    if pq_signer is not None:
        entry[COSIGNATURE_MEMBER] = cosignature_container(
            ROLE_WITNESS, reviewer.did, body, pq_signer, include_pub=include_pq_pub
        )
    evidence = gesture.setdefault("evidence", {})
    witnesses = evidence.setdefault("witness_signatures", [])
    witnesses.append(entry)
    return gesture


@dataclass
class QuorumResult:
    ok: bool
    stage: str  # receipt | pq_signature | quorum | evidence | accepted
    detail: str
    valid_count: int = 0
    #: Post-quantum report over the gesture and the witnesses that were counted
    #: (``sm_oversight.pq.pq_fields``). Never changes ``ok`` on its own and is
    #: excluded from ``==``. ``not-checked`` is not ``verified``.
    pq_present: bool = dc_field(default=False, compare=False)
    pq_status: str = dc_field(default=PQ_NOT_CHECKED, compare=False)
    pq_reason: str = dc_field(default=PQ_NOT_EVALUATED, compare=False)
    pq_detail: str = dc_field(default="", compare=False)
    pq_key_source: str | None = dc_field(default=None, compare=False)
    pq_checks: tuple[PQCheck, ...] = dc_field(default=(), compare=False)
    #: Witnesses whose classical signature verified but who were not counted
    #: because the post-quantum policy rejected their entry.
    pq_rejected_witnesses: int = dc_field(default=0, compare=False)


def bounded_issuer(receipt: object) -> bool:
    """False for a receipt whose ``issuer_did`` is a string too long to decode, or a
    ``did:key`` whose Ed25519 key identifies nobody (``keys.ed25519_key_problem``).

    Anything else is left to ``sm_arp`` to judge."""
    if not isinstance(receipt, dict):
        return True
    issuer = receipt.get("issuer_did")
    if not isinstance(issuer, str):
        return True
    if len(issuer) > MAX_DID_CHARS:
        return False
    return not issuer.startswith("did:key:") or usable_did(issuer)


def verify_quorum(
    gesture: dict[str, Any],
    *,
    m: int,
    trusted: set[str],
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> QuorumResult:
    """True iff the gesture is a valid ARP receipt AND ≥ ``m`` distinct trusted
    reviewers have valid witness signatures over it.

    Witnesses co-sign the issuer-signed body, not the issuer's signature, so the
    receipt is authenticated first (``sm_arp.verify_receipt``, strict): a gesture
    whose issuer signature does not verify is rejected at stage ``receipt`` however
    many witnesses it carries. Nothing is trusted about the gesture's contents here
    beyond that; the gate (``verify.inspect_legacy``) checks who issued it.

    ``pq_policy`` (``classical`` / ``auto`` / ``pq-required``) and the other
    ``pq_*`` arguments govern the optional post-quantum signatures (SPEC.md,
    "Post-quantum signatures"): the gesture's, checked right after its Ed25519
    signature (stage ``pq_signature``), and each witness's — a witness whose entry
    the policy rejects is not counted. ``pq_key_resolver`` is called as
    ``(signer_did, alg, kid)`` with the identity that signed the record being
    checked. A pin (``pq_pin_new``) is written only when the quorum is accepted.

    Never raises for a hostile gesture (stage ``evidence``); raises for an unknown
    ``pq_policy`` and other argument errors.
    """
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    try:
        result = check_quorum(gesture, m=m, trusted=trusted, pq=pq, gesture_checked=False)
    except HOSTILE_INPUT_ERRORS:
        result = QuorumResult(False, "evidence", "malformed gesture or witness list")
    fields, conflict = pq.finish(result.ok)
    result = replace(result, **fields)
    if conflict is not None:
        result = replace(result, ok=False, stage="pq_signature", detail=conflict)
    return result


def check_quorum(
    gesture: dict[str, Any],
    *,
    m: int,
    trusted: set[str],
    pq: PQContext,
    gesture_checked: bool,
) -> QuorumResult:
    """:func:`verify_quorum` without writing pins, for a caller that has more
    checks to make with the same ``pq`` context. ``gesture_checked`` says the
    caller already ran the gesture's post-quantum check in ``pq``."""
    if type(m) is not int or not 1 <= m <= len(trusted):
        return QuorumResult(False, "quorum", "invalid threshold")
    if not bounded_issuer(gesture):
        return QuorumResult(False, "receipt", "gesture receipt invalid: issuer_did unusable")
    receipt = verify_receipt(gesture)
    if not receipt.ok:
        return QuorumResult(False, "receipt", f"gesture receipt invalid: {receipt.detail}")
    if not gesture_checked:
        checked = pq.receipt(ROLE_GESTURE, gesture)
        if not checked.accepted:
            return QuorumResult(False, "pq_signature", f"gesture: {checked.detail}")
    body = witness_bytes(gesture)
    seen: set[str] = set()
    valid = 0
    rejected = 0
    witnesses = gesture.get("evidence", {}).get("witness_signatures", [])
    for w in witnesses:
        if not isinstance(w, dict):
            continue
        did = witness_did(w)
        if not isinstance(did, str) or did in seen or did not in trusted:
            continue
        try:
            verifying_key(did).verify(base64.b64decode(str(w["signature"]), validate=True), body)
        except (InvalidSignature, ValueError, KeyError, TypeError, binascii.Error):
            continue
        checked = pq.cosignature(ROLE_WITNESS, w, did, body)
        if not checked.accepted:
            # Not counted, like a witness whose Ed25519 signature fails. It is not
            # part of the verdict's post-quantum report either: the verdict does
            # not rest on it.
            rejected += 1
            continue
        pq.record(checked)
        seen.add(did)
        valid += 1
    note = f" ({rejected} witness(es) rejected by the post-quantum policy)" if rejected else ""
    if valid >= m:
        return QuorumResult(
            True,
            "accepted",
            f"{valid} of {m} required signatures{note}",
            valid,
            pq_rejected_witnesses=rejected,
        )
    return QuorumResult(
        False,
        "quorum",
        f"only {valid} of {m} required trusted signatures{note}",
        valid,
        pq_rejected_witnesses=rejected,
    )


__all__ = [
    "HOSTILE_INPUT_ERRORS",
    "LEGACY_WITNESS_DID",
    "WITNESS_DID",
    "QuorumResult",
    "add_witness",
    "bounded_issuer",
    "check_quorum",
    "verify_quorum",
    "witness_bytes",
    "witness_did",
]
