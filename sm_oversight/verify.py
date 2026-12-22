"""Historical inspection of 0.1 oversight records, and the denying legacy gate.

0.1 gated execution on a category-level approval: the approval reviews this
action, a quorum of trusted humans witnessed it, and ARP's authority chain admits
the action under it. 0.2 moved permission to exact-action approvals
(``sm_oversight.exact.preflight`` + ``sm_oversight.executor.Executor.reserve``);
the 0.1 algorithm survives here as ``inspect_legacy`` — evidence about an old
record, never permission for a new privileged write — and ``verify_oversight``
remains only so that a caller still wired to the 0.1 gate fails closed instead of
failing open.
"""

from __future__ import annotations

import warnings
from collections.abc import Mapping
from dataclasses import dataclass, replace
from dataclasses import field as dc_field
from typing import TYPE_CHECKING, Any

from sm_arp import verify_authority_chain, verify_receipt, verify_signature

from .context import APPROVED, OVERSIGHT_KEY
from .pq import (
    ARP_PQ_POLICY,
    PQ_FAILED,
    PQ_KEY_INLINE,
    PQ_NOT_CHECKED,
    PQ_NOT_EVALUATED,
    PQ_VERIFIED,
    ROLE_ACTION,
    ROLE_GESTURE,
    PQCheck,
    PQContext,
    PQKeyResolver,
)
from .quorum import HOSTILE_INPUT_ERRORS, bounded_issuer, check_quorum, with_witness_pq

if TYPE_CHECKING:
    from sm_signing import BindingStore


@dataclass
class OversightResult:
    ok: bool
    # receipt | issuer | signature | pq_signature | not_approved | reviews_mismatch | quorum
    # | authority | evidence | legacy | legacy_denied | accepted — plus the stages ``exact``
    # returns.
    stage: str
    detail: str
    #: The post-quantum report (SPEC.md, "Post-quantum signatures"), over every
    #: signed record the verdict rests on. These fields never change ``ok`` on
    #: their own and are excluded from ``==``: ``ok=True`` with
    #: ``pq_status="not-checked"`` means the verdict rests on Ed25519 only.
    #: ``pq_present``: any of those records carries a post-quantum container.
    pq_present: bool = dc_field(default=False, compare=False)
    #: ``verified`` (every record's post-quantum signature verified) / ``failed`` /
    #: ``not-checked``.
    pq_status: str = dc_field(default=PQ_NOT_CHECKED, compare=False)
    #: Why, for the record that decided ``pq_status``; ``not-evaluated`` when the
    #: verification stopped before any post-quantum check.
    pq_reason: str = dc_field(default=PQ_NOT_EVALUATED, compare=False)
    pq_detail: str = dc_field(default="", compare=False)
    #: ``resolver`` / ``pinned`` / ``inline`` / ``None`` (for ``verified``, the
    #: weakest source among the records).
    pq_key_source: str | None = dc_field(default=None, compare=False)
    #: One report per signed record, in the order they were checked.
    pq_checks: tuple[PQCheck, ...] = dc_field(default=(), compare=False)

    @property
    def pq_verified(self) -> bool | None:
        """``True`` verified under keys the verifier vouches for (weakest
        ``pq_key_source`` ``resolver`` or ``pinned``), ``False`` failed, ``None``
        otherwise: not checked, or verified only under a key a record itself
        carries (``pq_key_source == "inline"``), which anyone who can forge the
        Ed25519 signature can produce. ``pq_status`` still says ``verified``."""
        if self.pq_status == PQ_VERIFIED and self.pq_key_source == PQ_KEY_INLINE:
            return None
        if self.pq_status == PQ_VERIFIED:
            return True
        if self.pq_status == PQ_FAILED:
            return False
        return None

    @classmethod
    def accepted(cls) -> OversightResult:
        return cls(True, "accepted", "action is human-approved with quorum")


def finish(pq: PQContext, result: OversightResult) -> OversightResult:
    """Attach the post-quantum report to ``result`` and, for an accepted result,
    write the pins staged by ``pq_pin_new``. Called once per verification, after
    its last check: a rejected result never leaves a pin behind."""
    fields, conflict = pq.finish(result.ok)
    result = replace(result, **fields)
    if conflict is not None:
        result = replace(result, ok=False, stage="pq_signature", detail=conflict)
    return result


def inspect_legacy(
    action: dict[str, Any],
    approval: dict[str, Any],
    *,
    required_m: int,
    trusted_reviewers: set[str],
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
    witness_pq: Mapping[str, Any] | None = None,
) -> OversightResult:
    """Inspect a 0.1-style record: was ``action`` approved by ``approval`` with an
    M-of-N human quorum? Historical evidence only — never permission (SPEC §5).

    Stages, in order, rejecting at the first failure:

    1. ``receipt`` — ``approval`` is a valid ARP receipt (strict): its own issuer
       signature verifies. Witnesses co-sign the issuer-signed body, so a gesture
       whose issuer signature is garbage is rejected before any witness is counted.
    2. ``issuer`` — the gesture was issued by one of ``trusted_reviewers``.
    3. ``signature`` — the executed ``action``'s issuer signature verifies.
    4. ``not_approved`` — the gesture is an ``approved`` decision that reviewed a
       proposal (``reviews_receipt_id`` present).
    5. ``reviews_mismatch`` — ``action.granted_by_receipt_id`` equals
       ``approval.receipt_id`` (closing proposed → approved → executed).
    6. ``quorum`` — ≥ ``required_m`` distinct trusted reviewers witnessed the
       approval (``verify_quorum``).
    7. ``authority`` — ``sm_arp.verify_authority_chain`` admits ``action`` under
       ``approval`` (grant authenticated; scope, expiry, grantee, principal).

    Post-quantum signatures (``pq_policy`` and the other ``pq_*`` arguments, the
    same for every record checked): stage ``pq_signature`` follows stage 1 (the
    approval, which is also the grant of stage 7) and stage 3 (the executed
    action), and each witness of stage 6 is held to the same policy. A pin is
    written only when every stage accepted. ``witness_pq`` carries the witnesses'
    post-quantum co-signatures next to ``approval`` (``quorum.add_witness``); one
    written inside a witness entry by sm-oversight 0.4 is read too.

    Never raises for hostile records (stage ``evidence``).
    """
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    try:
        result = _inspect_legacy(action, approval, required_m, trusted_reviewers, pq, witness_pq)
    except HOSTILE_INPUT_ERRORS:
        result = OversightResult(False, "evidence", "malformed approval or action")
    return finish(pq, result)


def _inspect_legacy(
    action: dict[str, Any],
    approval: dict[str, Any],
    required_m: int,
    trusted_reviewers: set[str],
    pq: PQContext,
    witness_pq: Mapping[str, Any] | None,
) -> OversightResult:
    # Witness co-signatures written inside the entries (0.4) move next to the
    # approval, which is then the ARP receipt sm-arp verifies (stages 1 and 7).
    approval, witness_pq = with_witness_pq(approval, witness_pq)
    if not bounded_issuer(approval):
        return OversightResult(False, "receipt", "approval receipt invalid: issuer_did unusable")
    receipt = verify_receipt(approval, pq_policy=ARP_PQ_POLICY)
    if not receipt.ok:
        return OversightResult(False, "receipt", f"approval receipt invalid: {receipt.detail}")
    checked = pq.receipt(ROLE_GESTURE, approval)
    if not checked.accepted:
        return OversightResult(False, "pq_signature", f"approval: {checked.detail}")
    if approval.get("issuer_did") not in trusted_reviewers:
        return OversightResult(False, "issuer", "approval was not issued by a trusted reviewer")
    if not bounded_issuer(action) or not verify_signature(action, pq_policy=ARP_PQ_POLICY).ok:
        return OversightResult(False, "signature", "invalid execution signature")
    checked = pq.receipt(ROLE_ACTION, action)
    if not checked.accepted:
        return OversightResult(False, "pq_signature", f"executed action: {checked.detail}")
    osp = approval.get("action", {}).get("machine_payload", {}).get(OVERSIGHT_KEY, {})
    if osp.get("decision") != APPROVED:
        return OversightResult(
            False, "not_approved", "approval gesture is not an 'approved' decision"
        )
    if not osp.get("reviews_receipt_id"):
        return OversightResult(
            False, "not_approved", "approval reviewed no proposal (missing reviews_receipt_id)"
        )

    if action.get("action", {}).get("granted_by_receipt_id") != approval.get("receipt_id"):
        return OversightResult(False, "reviews_mismatch", "action does not reference this approval")

    q = check_quorum(
        approval,
        m=required_m,
        trusted=trusted_reviewers,
        pq=pq,
        gesture_checked=True,
        witness_pq=witness_pq,
    )
    if not q.ok:
        return OversightResult(False, q.stage, q.detail)

    # The approval is a grant its principal did not sign: a reviewer issued it. The
    # issuer stage established that the reviewer is one the caller trusts, and sm-arp
    # (0.6.1 and later, ARP §4.5 step 3a) admits such a grant only for an issuer named
    # here.
    a = verify_authority_chain(
        action,
        {approval["receipt_id"]: approval},
        trusted_grant_issuers={approval["issuer_did"]},
        pq_policy=ARP_PQ_POLICY,
    )
    if not a.ok:
        return OversightResult(False, "authority", a.detail)

    return OversightResult(True, "legacy", "legacy category evidence only")


def verify_oversight(
    action: dict[str, Any],
    approval: dict[str, Any],
    *,
    required_m: int,
    trusted_reviewers: set[str],
) -> OversightResult:
    """Deprecated 0.1 execution gate. Always denies.

    0.1 callers used this result as permission to execute; 0.2 withdrew that
    (README "Migration"). It is kept, denying, so a caller not yet migrated fails
    closed. It implements no algorithm — ``inspect_legacy`` carries the 0.1 stages
    as historical evidence, and ``exact.preflight`` + ``Executor.reserve`` are the
    permission-granting path. Scheduled for removal in 1.0.
    """
    warnings.warn(
        "sm_oversight.verify_oversight always denies; use sm_oversight.exact.preflight and "
        "Executor.reserve for permission, inspect_legacy for historical evidence",
        DeprecationWarning,
        stacklevel=2,
    )
    return OversightResult(
        False,
        "legacy_denied",
        "legacy gate denies execution; fresh exact-action approval required",
    )
