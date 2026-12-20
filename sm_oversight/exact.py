"""Exact-action approvals. Policy and outgoing requests come from the relying party."""

from __future__ import annotations

import base64
import hashlib
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from typing import TYPE_CHECKING, Any

import jcs
from cryptography.exceptions import InvalidSignature
from sm_arp import (
    Identity,
    build_action,
    chain_link,
    verify_receipt,
)

from .keys import usable_did, verifying_key
from .pq import (
    COSIGNATURE_MEMBER,
    ROLE_DECISION,
    ROLE_OUTCOME,
    ROLE_PROPOSAL,
    ROLE_VOTE,
    PQContext,
    PQKeyResolver,
    cosignature_container,
    issue,
)
from .verify import OversightResult, finish
from .wire import validate_value

if TYPE_CHECKING:
    from sm_signing import BindingStore, Signer

Receipt = dict[str, Any]
VERSION = "sm-oversight/0.2"
# ARP category "other" requires machine_payload.action_type_label (ARP §4.3), and
# sm-arp 0.8 and later reject a proposal without one.
PROPOSAL_LABEL = "oversight_proposal"


def _without_label(payload: dict[str, Any]) -> dict[str, Any] | None:
    """A proposal's payload without its ``action_type_label``, or ``None`` when the
    label is there and is not :data:`PROPOSAL_LABEL`. Proposals signed before the
    label was written carry none and are read as before."""
    if not isinstance(payload, dict):
        return None
    rest = {k: v for k, v in payload.items() if k != "action_type_label"}
    if "action_type_label" in payload and payload["action_type_label"] != PROPOSAL_LABEL:
        return None
    return rest


def _digest(value: Any) -> str:
    return hashlib.sha256(jcs.canonicalize(value)).hexdigest()


@dataclass(frozen=True)
class Policy:
    principal: str
    agent: str
    executor: str
    operation: str
    reviewers: tuple[str, ...]
    threshold: int
    revision: str

    def __post_init__(self) -> None:
        if type(self.threshold) is not int or not 1 <= self.threshold <= len(self.reviewers):
            raise ValueError("invalid threshold")
        if len(set(self.reviewers)) != len(self.reviewers):
            raise ValueError("duplicate reviewer")
        if not all((self.principal, self.agent, self.executor, self.operation, self.revision)):
            raise ValueError("missing policy authority or operation")
        if {self.agent, self.executor}.intersection(self.reviewers):
            raise ValueError("reviewers must use keys independent of the agent and executor")
        for reviewer in self.reviewers:
            verifying_key(reviewer)

    def digest(self) -> str:
        return _digest({**vars(self), "reviewers": sorted(self.reviewers)})


def propose(
    agent: Identity,
    policy: Policy,
    request: Receipt,
    *,
    summary: str,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> Receipt:
    """The agent's signed pending proposal. ``pq_signer`` (an ML-DSA signer from
    the ``pq`` extra, or several) makes it a hybrid receipt; ``include_pq_pub=False``
    leaves the ML-DSA public key out (the verifier then needs a resolver)."""
    validate_value(request)
    if agent.did != policy.agent:
        raise ValueError("wrong agent")
    return issue(
        agent,
        pq_signer,
        include_pq_pub,
        principal_did=policy.principal,
        action=build_action(
            category="other",
            outcome="pending",
            human_summary=summary,
            machine_payload={
                "action_type_label": PROPOSAL_LABEL,
                "version": VERSION,
                "policy": policy.digest(),
                "request": request,
            },
        ),
    )


def decide(
    reviewer: Identity,
    proposal: Receipt,
    policy: Policy,
    *,
    decision: str,
    expires: str,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> Receipt:
    """A reviewer's signed decision on ``proposal``; ``pq_signer`` as in :func:`propose`."""
    if decision not in {"approve", "deny", "escalate", "request_changes"}:
        raise ValueError("unknown decision")
    return issue(
        reviewer,
        pq_signer,
        include_pq_pub,
        principal_did=policy.principal,
        action=build_action(
            category="decision_made",
            human_summary=decision,
            machine_payload={
                "version": VERSION,
                "proposal": chain_link(proposal),
                "policy": policy.digest(),
                "decision": decision,
                "expires": expires,
            },
        ),
    )


def _vote_bytes(decision: Receipt, signer: str) -> bytes:
    return b"sm-oversight/0.2/vote\x00" + bytes(
        jcs.canonicalize({"decision_digest": chain_link(decision), "signer": signer})
    )


def vote(
    signer: Identity,
    decision: Receipt,
    *,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> dict[str, Any]:
    """A detached vote ``{"signer", "signature"}`` for ``decision``.

    ``pq_signer`` adds a post-quantum co-signature as the member
    ``hybrid_signatures``. The Ed25519 vote signature does not cover it (the vote
    bytes have no extension point), so a verifier takes its key only from its
    resolver or a pin, never from the vote's own ``pub``. Without ``pq_signer``
    the vote is byte-for-byte what it always was.
    """
    message = _vote_bytes(decision, signer.did)
    entry: dict[str, Any] = {
        "signer": signer.did,
        "signature": base64.b64encode(signer.sign(message)).decode("ascii"),
    }
    if pq_signer is not None:
        entry[COSIGNATURE_MEMBER] = cosignature_container(
            ROLE_VOTE, signer.did, message, pq_signer, include_pub=include_pq_pub
        )
    return entry


def preflight(
    proposal: Receipt,
    decision: Receipt,
    votes: list[dict[str, Any]],
    policy: Policy,
    outgoing: Receipt,
    *,
    at: datetime,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> OversightResult:
    """Authenticate a bundle against local policy and final request. Reservation is separate.

    Post-quantum signatures (SPEC.md, "Post-quantum signatures") are checked under
    ``pq_policy`` (``classical`` / ``auto`` / ``pq-required``) on the proposal, the
    decision and every vote, with the same resolver, binding store and switches;
    a rejection is stage ``pq_signature``. ``pq_key_resolver`` is called as
    ``(signer_did, alg, kid)`` with the identity that signed the record being
    checked. ``pq_pin_new`` writes a pin only when the whole bundle is accepted.
    The result reports the post-quantum status separately (``pq_status`` etc.).
    """
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    return finish(pq, check_bundle(proposal, decision, votes, policy, outgoing, at=at, pq=pq))


def check_bundle(
    proposal: Receipt,
    decision: Receipt,
    votes: list[dict[str, Any]],
    policy: Policy,
    outgoing: Receipt,
    *,
    at: datetime,
    pq: PQContext,
) -> OversightResult:
    """:func:`preflight` without writing pins: for a caller (``Executor.reserve``,
    ``inspect_outcome``) that still has checks to make with the same ``pq``."""
    try:
        validate_value(outgoing)
        for role, item in ((ROLE_PROPOSAL, proposal), (ROLE_DECISION, decision)):
            if not usable_did(item["issuer_did"]):
                return OversightResult(False, "receipt", "invalid receipt or principal")
            result = verify_receipt(item)
            if not result.ok or item["principal_did"] != policy.principal:
                return OversightResult(False, "receipt", "invalid receipt or principal")
            checked = pq.receipt(role, item)
            if not checked.accepted:
                return OversightResult(False, "pq_signature", f"{role}: {checked.detail}")
        proposed = proposal["action"]
        reviewed = decision["action"]
        intent = proposed["machine_payload"]
        choice = reviewed["machine_payload"]
        if (
            proposal["issuer_did"] != policy.agent
            or proposed["category"] != "other"
            or proposed["outcome"] != "pending"
            or reviewed["category"] != "decision_made"
            or reviewed["outcome"] != "completed"
            or decision["issuer_did"] not in policy.reviewers
            or choice["decision"] != "approve"
        ):
            return OversightResult(False, "authority", "unexpected issuer or decision")
        if (
            _without_label(intent)
            != {"version": VERSION, "policy": policy.digest(), "request": outgoing}
            or _digest(intent["request"]) != _digest(outgoing)
            or choice
            != {
                "version": VERSION,
                "policy": policy.digest(),
                "decision": "approve",
                "proposal": chain_link(proposal),
                "expires": choice["expires"],
            }
        ):
            return OversightResult(False, "intent", "proposal, policy or request mismatch")
        if not (
            datetime.fromisoformat(proposal["issued_at"])
            <= datetime.fromisoformat(decision["issued_at"])
            <= at
            < datetime.fromisoformat(choice["expires"])
        ):
            return OversightResult(False, "time", "outside validity interval")
        signers = set()
        if len(votes) > len(policy.reviewers):
            return OversightResult(False, "quorum", "too many votes")
        for entry in votes:
            signer = entry["signer"]
            if signer not in policy.reviewers or signer in signers:
                return OversightResult(False, "quorum", "ineligible or repeated reviewer")
            message = _vote_bytes(decision, signer)
            verifying_key(signer).verify(
                base64.b64decode(entry["signature"], validate=True), message
            )
            checked = pq.cosignature(ROLE_VOTE, entry, signer, message)
            pq.record(checked)
            if not checked.accepted:
                return OversightResult(False, "pq_signature", f"vote by {signer}: {checked.detail}")
            signers.add(signer)
        if len(signers) < policy.threshold:
            return OversightResult(False, "quorum", "insufficient votes")
    except (
        InvalidSignature,
        KeyError,
        TypeError,
        ValueError,
        AttributeError,
        OverflowError,
        RecursionError,
    ):
        return OversightResult(False, "evidence", "malformed or invalid evidence")
    return OversightResult(True, "verified", "exact request approved")


def record_outcome(
    executor: Identity,
    policy: Policy,
    proposal: Receipt,
    decision: Receipt,
    outgoing: Receipt,
    *,
    state: str,
    provider_ref: str,
    pq_signer: Signer | Sequence[Signer] | None = None,
    include_pq_pub: bool = True,
) -> Receipt:
    """Sign the executor's observation. Provider evidence can be retained separately.
    ``pq_signer`` as in :func:`propose`."""
    if executor.did != policy.executor or state not in {"succeeded", "failed", "unknown"}:
        raise ValueError("invalid executor or state")
    return issue(
        executor,
        pq_signer,
        include_pq_pub,
        principal_did=policy.principal,
        action=build_action(
            category="attestation_issued",
            human_summary=state,
            machine_payload={
                "version": VERSION,
                "proposal": chain_link(proposal),
                "decision": chain_link(decision),
                "request_digest": _digest(outgoing),
                "state": state,
                "provider_ref": provider_ref,
            },
        ),
    )


def inspect_outcome(
    outcome: Receipt,
    proposal: Receipt,
    decision: Receipt,
    votes: list[dict[str, Any]],
    policy: Policy,
    outgoing: Receipt,
    *,
    reserved_at: datetime,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> OversightResult:
    """reserved_at must come from the executor's trusted reservation history.

    The ``pq_*`` arguments are applied, unchanged, to the bundle (as in
    :func:`preflight`) and to the outcome receipt."""
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    return finish(
        pq,
        _inspect_outcome(
            outcome, proposal, decision, votes, policy, outgoing, reserved_at=reserved_at, pq=pq
        ),
    )


def _inspect_outcome(
    outcome: Receipt,
    proposal: Receipt,
    decision: Receipt,
    votes: list[dict[str, Any]],
    policy: Policy,
    outgoing: Receipt,
    *,
    reserved_at: datetime,
    pq: PQContext,
) -> OversightResult:
    checked = check_bundle(proposal, decision, votes, policy, outgoing, at=reserved_at, pq=pq)
    if not checked.ok:
        return checked
    try:
        evidence = outcome["action"]["machine_payload"]
        if (
            usable_did(outcome["issuer_did"])
            and verify_receipt(outcome).ok
            and outcome["issuer_did"] == policy.executor
            and outcome["principal_did"] == policy.principal
            and outcome["action"]["category"] == "attestation_issued"
            and outcome["action"]["outcome"] == "completed"
            and datetime.fromisoformat(outcome["issued_at"]) >= reserved_at.replace(microsecond=0)
            and evidence["version"] == VERSION
            and evidence["proposal"] == chain_link(proposal)
            and evidence["decision"] == chain_link(decision)
            and evidence["request_digest"] == _digest(outgoing)
            and evidence["state"] in {"succeeded", "failed", "unknown"}
        ):
            attested = pq.receipt(ROLE_OUTCOME, outcome)
            if not attested.accepted:
                return OversightResult(False, "pq_signature", f"outcome: {attested.detail}")
            return OversightResult(True, evidence["state"], "executor attestation verified")
    except (KeyError, TypeError, AttributeError, ValueError, RecursionError, OverflowError):
        pass
    return OversightResult(False, "outcome", "invalid executor evidence")
