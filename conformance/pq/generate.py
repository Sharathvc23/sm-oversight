"""Regenerate the stored vectors: the post-quantum vectors in this directory and
the plain booking vector, ``conformance/booking.json``.

    pip install -e '.[pq]'
    python conformance/pq/generate.py

Every key is derived from a public label (test keys, never real ones), and every
receipt id and timestamp is fixed, so the Ed25519 parts are reproducible. ML-DSA
signing is randomized, so the ``sig`` values change on every run; the stored
files are the vectors, and the tests check them as stored. Regenerate only when
the wire format changes on purpose.
"""

from __future__ import annotations

import hashlib
import json
import sys
from pathlib import Path
from typing import Any

import sm_arp.receipts as arp_receipts
from sm_arp import Identity
from sm_signing import SigAlg, load_signer, multikey_encode

from sm_oversight import add_witness, build_oversight_approval
from sm_oversight.exact import Policy, decide, propose, record_outcome, vote

HERE = Path(__file__).resolve().parent


def ed25519(label: str) -> Identity:
    return Identity.from_seed(hashlib.sha256(f"sm-oversight test key: {label}".encode()).digest())


def ml_dsa(label: str) -> Any:
    seed = hashlib.sha256(f"sm-oversight test ml-dsa key: {label}".encode()).digest()
    return load_signer(SigAlg.ML_DSA_65, seed)


class FixedClock:
    """Feeds fixed receipt ids and timestamps to sm_arp.issue_receipt."""

    def __init__(self, stamps: list[tuple[str, str]]) -> None:
        self.stamps = list(stamps)
        self.current: tuple[str, str] | None = None

    def next(self) -> None:
        self.current = self.stamps.pop(0)

    def install(self) -> None:
        arp_receipts.new_receipt_id = lambda: self._value(0)  # type: ignore[assignment]
        arp_receipts.now_iso = lambda: self._value(1)  # type: ignore[assignment]

    def _value(self, index: int) -> str:
        assert self.current is not None
        return self.current[index]


def keys_of(signers: dict[str, Any]) -> dict[str, str]:
    return {did: multikey_encode(s.alg, s.public_key_bytes()) for did, s in signers.items()}


def plain_booking(clock: FixedClock) -> dict[str, Any]:
    """The exact-action bundle with Ed25519 signatures only, one reviewer."""
    owner, agent, executor = (ed25519(x) for x in ("plain owner", "plain agent", "plain executor"))
    policy = Policy(owner.did, agent.did, executor.did, "flight.book/1", (owner.did,), 1, "1")
    request = {"fare_minor": 43200, "currency": "USD", "flight": "DEMO-42"}
    clock.next()
    proposal = propose(agent, policy, request, summary="Book flight")
    clock.next()
    decision = decide(
        owner, proposal, policy, decision="approve", expires="2026-12-06T10:30:00+00:00"
    )
    return {
        "policy": {**vars(policy), "reviewers": sorted(policy.reviewers)},
        "request": request,
        "proposal": proposal,
        "decision": decision,
        "votes": [vote(owner, decision)],
        "at": "2026-12-06T10:05:00+00:00",
    }


def booking(clock: FixedClock) -> dict[str, Any]:
    owner, agent, executor, second = (
        ed25519(x) for x in ("owner", "agent", "executor", "second reviewer")
    )
    pq = {
        i.did: ml_dsa(label)
        for i, label in (
            (owner, "owner"),
            (agent, "agent"),
            (executor, "executor"),
            (second, "second"),
        )
    }
    policy = Policy(
        owner.did, agent.did, executor.did, "flight.book/1", (owner.did, second.did), 2, "1"
    )
    request = {"fare_minor": 43200, "currency": "USD", "flight": "DEMO-42"}
    clock.next()
    proposal = propose(agent, policy, request, summary="Book flight", pq_signer=pq[agent.did])
    clock.next()
    decision = decide(
        owner,
        proposal,
        policy,
        decision="approve",
        expires="2026-12-06T10:30:00+00:00",
        pq_signer=pq[owner.did],
        include_pq_pub=False,
    )
    votes = [
        vote(owner, decision, pq_signer=pq[owner.did]),
        vote(second, decision, pq_signer=pq[second.did], include_pq_pub=False),
    ]
    clock.next()
    outcome = record_outcome(
        executor,
        policy,
        proposal,
        decision,
        request,
        state="succeeded",
        provider_ref="demo-confirmation",
        pq_signer=pq[executor.did],
    )
    return {
        "description": (
            "Exact-action bundle with post-quantum signatures on every record: "
            "proposal (pub included), decision (pub omitted), two votes (one with "
            "pub, one without) and the executor outcome. pq_keys are the keys a "
            "verifier trusts, each for its own signer."
        ),
        "policy": {**vars(policy), "reviewers": sorted(policy.reviewers)},
        "request": request,
        "at": "2026-12-06T10:05:00+00:00",
        "reserved_at": "2026-12-06T10:05:00+00:00",
        "pq_keys": keys_of(pq),
        "proposal": proposal,
        "decision": decision,
        "votes": votes,
        "outcome": outcome,
    }


def legacy(clock: FixedClock) -> dict[str, Any]:
    principal, agent = ed25519("principal"), ed25519("agent")
    r1, r2, r3 = (ed25519(f"reviewer {n}") for n in (1, 2, 3))
    pq = {
        i.did: ml_dsa(label)
        for i, label in ((agent, "agent"), (r1, "reviewer 1"), (r2, "reviewer 2"))
    }
    clock.next()
    approval = build_oversight_approval(
        r1,
        principal_did=principal.did,
        agent_did=agent.did,
        reviews_receipt_id="00000000-0000-4000-8000-000000000001",
        action_category="purchase",
        grant_expires_at="2099-01-01T00:00:00Z",
        pq_signer=pq[r1.did],
    )
    witness_pq: dict[str, Any] = {}
    add_witness(approval, r1, pq_signer=pq[r1.did], witness_pq=witness_pq)
    add_witness(approval, r2, pq_signer=pq[r2.did], include_pq_pub=False, witness_pq=witness_pq)
    add_witness(approval, r3)  # classical only
    clock.next()
    action = arp_receipts.build_action(
        category="purchase",
        human_summary="execute buy",
        granted_by_receipt_id=approval["receipt_id"],
    )
    executed = arp_receipts.issue_receipt(agent, principal_did=principal.did, action=action)
    from sm_oversight.pq import hybridize_receipt

    executed = hybridize_receipt(agent, executed, pq[agent.did])
    return {
        "description": (
            "0.1-style gesture (historical inspection path): a hybrid approval with "
            "three witnesses (two with post-quantum co-signatures, carried next to "
            "the approval in witness_pq; one Ed25519 only) and a hybrid executed action."
        ),
        "trusted": sorted({r1.did, r2.did, r3.did}),
        "m": 2,
        "pq_keys": keys_of(pq),
        "approval": approval,
        "witness_pq": witness_pq,
        "action": executed,
    }


def main() -> None:
    clock = FixedClock(
        [
            ("6f1c2a0e-3b4d-4e5f-8a6b-7c8d9e0f1a2b", "2026-12-06T10:00:00Z"),
            ("7a2d3b1f-4c5e-4f60-9b7c-8d9e0f1a2b3c", "2026-12-06T10:01:00Z"),
            ("8b3e4c2a-5d6f-4071-8c8d-9e0f1a2b3c4d", "2026-12-06T10:06:00Z"),
            ("9c4f5d3b-6e70-4182-9d9e-0f1a2b3c4d5e", "2026-12-06T09:00:00Z"),
            ("ad506e4c-7f81-4293-8eaf-1a2b3c4d5e6f", "2026-12-06T09:30:00Z"),
            ("be617f5d-8092-43a4-9fb0-2b3c4d5e6f70", "2026-12-06T10:00:00Z"),
            ("cf7280ae-91a3-44b5-8ac1-3c4d5e6f7081", "2026-12-06T10:01:00Z"),
        ]
    )
    clock.install()
    for name, build in (
        ("booking-hybrid.json", booking),
        ("legacy-hybrid.json", legacy),
        ("../booking.json", plain_booking),
    ):
        path = HERE / name
        path.write_text(json.dumps(build(clock), indent=2) + "\n", encoding="utf-8")
        print("wrote", path, file=sys.stderr)


if __name__ == "__main__":
    main()
