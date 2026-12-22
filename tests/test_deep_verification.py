"""Checks against independent references and a naive model of the quorum rules.

- Ed25519 keys that identify nobody (RFC 8032 section 5.1.3; the eight points of
  small order) are refused wherever a signature is counted.
- Exact-action quorum (``preflight``): every subset of up to four reviewers against
  the rule "at least ``threshold`` distinct eligible reviewers, each vote valid".
- Legacy M-of-N quorum (``verify_quorum``): distinct trusted witnesses only.
- The validity window ``proposal.issued_at <= decision.issued_at <= at < expires``
  at its edges, and across UTC offsets.
"""

from __future__ import annotations

import base64
import itertools
import os
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta, timezone

import pytest
from sm_arp import Identity, issue_receipt

from sm_oversight import add_witness, build_oversight_approval, verify_quorum
from sm_oversight.exact import Policy, decide, preflight, propose, vote
from sm_oversight.keys import ed25519_key_problem, usable_did

P = 2**255 - 19
SMALL_ORDER_Y = [
    0,
    1,
    0x05FC536D880238B13933C6D305ACDFD5F098EFF289F4C345B027B2C28F95E826,
    0x7A03AC9277FDC74EC6CC392CFA53202A0F67100D760B3CBA4FD84D3D706A17C7,
    P - 1,
    P,
    P + 1,
]
SMALL_ORDER_KEYS = [
    (y | sign << 255).to_bytes(32, "little") for y in SMALL_ORDER_Y for sign in (0, 1)
]
NEUTRAL = (1).to_bytes(32, "little")
CONSTANT_SIGNATURE = NEUTRAL + bytes(32)
_B58 = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"


def _did(raw: bytes) -> str:
    data = b"\xed\x01" + raw
    n = int.from_bytes(data, "big")
    out = ""
    while n:
        n, r = divmod(n, 58)
        out = _B58[r] + out
    return "did:key:z" + out


NEUTRAL_DID = _did(NEUTRAL)


@dataclass
class _NobodyIdentity:
    """Signs anything with the constant signature, under the neutral key."""

    did: str = NEUTRAL_DID

    def sign(self, message: bytes) -> bytes:
        return CONSTANT_SIGNATURE


# --- Ed25519 keys that identify nobody ------------------------------------------------


def test_fourteen_small_order_encodings_and_non_canonical_keys_are_refused() -> None:
    assert len(set(SMALL_ORDER_KEYS)) == 14
    for key in SMALL_ORDER_KEYS:
        assert ed25519_key_problem(key) is not None, key.hex()
    for y in (P + 2, P + 3, 2**255 - 1):
        assert ed25519_key_problem(y.to_bytes(32, "little")) is not None
    for _ in range(20):
        assert ed25519_key_problem(_real()) is None
    assert ed25519_key_problem(bytes(31)) is not None
    assert not usable_did(NEUTRAL_DID)
    assert usable_did(Identity.generate().did)
    assert not usable_did(None)


def _real() -> bytes:
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

    return Ed25519PrivateKey.generate().public_key().public_bytes_raw()


def test_a_policy_refuses_a_small_order_reviewer() -> None:
    owner, agent, executor = (Identity.generate() for _ in range(3))
    with pytest.raises(ValueError):
        Policy(owner.did, agent.did, executor.did, "op", (NEUTRAL_DID,), 1, "r")


def _gesture(issuer: object = None) -> dict:
    reviewer = Identity.generate()
    return build_oversight_approval(
        issuer or reviewer,  # type: ignore[arg-type]
        principal_did=Identity.generate().did,
        agent_did=Identity.generate().did,
        reviews_receipt_id="proposal",
        action_category="c",
        grant_expires_at="2099-01-01T00:00:00Z",
    )


def test_a_small_order_witness_is_never_counted() -> None:
    gesture = _gesture()
    gesture.setdefault("evidence", {})["witness_signatures"] = [
        {"witness_did": NEUTRAL_DID, "signature": base64.b64encode(CONSTANT_SIGNATURE).decode()}
    ]
    result = verify_quorum(gesture, m=1, trusted={NEUTRAL_DID})
    assert not result.ok and result.valid_count == 0


def test_a_gesture_issued_under_a_small_order_key_is_refused() -> None:
    forged = _gesture(_NobodyIdentity())
    honest = Identity.generate()
    add_witness(forged, honest)
    result = verify_quorum(forged, m=1, trusted={honest.did})
    assert not result.ok and result.stage == "receipt"


def test_a_proposal_issued_under_a_small_order_key_is_refused() -> None:
    owner, executor, reviewer = (Identity.generate() for _ in range(3))
    policy = Policy(owner.did, NEUTRAL_DID, executor.did, "op", (reviewer.did,), 1, "r")
    request = {"fare": 1}
    proposal = issue_receipt(
        _NobodyIdentity(),  # type: ignore[arg-type]
        principal_did=owner.did,
        action=_proposal_action(policy, request),
    )
    decision = decide(
        reviewer, proposal, policy, decision="approve", expires=_in(minutes=5).isoformat()
    )
    result = preflight(proposal, decision, [vote(reviewer, decision)], policy, request, at=_in())
    assert not result.ok and result.stage == "receipt"


def _proposal_action(policy: Policy, request: dict) -> dict:
    from sm_arp import build_action

    from sm_oversight.exact import PROPOSAL_LABEL, VERSION

    return build_action(
        category="other",
        outcome="pending",
        human_summary="s",
        machine_payload={
            "action_type_label": PROPOSAL_LABEL,
            "version": VERSION,
            "policy": policy.digest(),
            "request": request,
        },
    )


def _in(**delta: float) -> datetime:
    return datetime.now(UTC) + timedelta(**delta)


# --- exact-action quorum ------------------------------------------------------------


@pytest.fixture(scope="module")
def panel() -> dict:
    owner, agent, executor, outsider = (Identity.generate() for _ in range(4))
    return {
        "owner": owner,
        "agent": agent,
        "executor": executor,
        "outsider": outsider,
        "reviewers": [Identity.generate() for _ in range(4)],
    }


def _bundle(panel: dict, n: int, t: int):
    reviewers = panel["reviewers"][:n]
    policy = Policy(
        panel["owner"].did,
        panel["agent"].did,
        panel["executor"].did,
        "op",
        tuple(r.did for r in reviewers),
        t,
        "r",
    )
    request = {"fare": 1}
    proposal = propose(panel["agent"], policy, request, summary="s")
    decision = decide(
        reviewers[0], proposal, policy, decision="approve", expires=_in(minutes=5).isoformat()
    )
    return reviewers, policy, request, proposal, decision


@pytest.mark.parametrize(("n", "t"), [(n, t) for n in range(1, 5) for t in range(1, n + 1)])
def test_exact_quorum_counts_distinct_eligible_reviewers(panel: dict, n: int, t: int) -> None:
    reviewers, policy, request, proposal, decision = _bundle(panel, n, t)
    votes = {r.did: vote(r, decision) for r in reviewers}
    for size in range(0, n + 1):
        for combo in itertools.combinations(reviewers, size):
            got = preflight(
                proposal, decision, [votes[r.did] for r in combo], policy, request, at=_in()
            )
            assert got.ok == (size >= t), (n, t, size, got.detail)
    # An outsider's valid vote never counts, and spoils the bundle.
    outsider = vote(panel["outsider"], decision)
    honest = [votes[r.did] for r in reviewers[: t - 1]]
    assert not preflight(proposal, decision, [*honest, outsider], policy, request, at=_in()).ok
    # A repeated vote is one reviewer, and the bundle is refused.
    assert not preflight(
        proposal, decision, [votes[reviewers[0].did]] * 2, policy, request, at=_in()
    ).ok
    # A forged vote by an eligible reviewer spoils the bundle.
    forged = {"signer": reviewers[-1].did, "signature": base64.b64encode(os.urandom(64)).decode()}
    full = [votes[r.did] for r in reviewers[:t]]
    assert not preflight(proposal, decision, [*full[:-1], forged], policy, request, at=_in()).ok


def test_a_policy_refuses_duplicate_reviewers_and_its_digest_ignores_their_order(
    panel: dict,
) -> None:
    a, b = panel["reviewers"][:2]
    base = (panel["owner"].did, panel["agent"].did, panel["executor"].did, "op")
    with pytest.raises(ValueError):
        Policy(*base, (a.did, a.did), 1, "r")
    assert (
        Policy(*base, (a.did, b.did), 1, "r").digest()
        == Policy(*base, (b.did, a.did), 1, "r").digest()
    )


# --- the validity window --------------------------------------------------------------


def test_validity_window_edges(panel: dict) -> None:
    reviewers, policy, request, proposal, _ = _bundle(panel, 1, 1)
    expires = datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=10)
    decision = decide(
        reviewers[0], proposal, policy, decision="approve", expires=expires.isoformat()
    )
    votes = [vote(reviewers[0], decision)]
    issued = datetime.fromisoformat(decision["issued_at"])

    def ok(at: datetime) -> bool:
        return preflight(proposal, decision, votes, policy, request, at=at).ok

    assert ok(issued)
    assert not ok(issued - timedelta(microseconds=1))
    assert ok(expires - timedelta(microseconds=1))
    assert not ok(expires)  # exclusive
    india = timezone(timedelta(hours=5, minutes=30))
    assert ok(expires.astimezone(india) - timedelta(microseconds=1))
    assert not ok(expires.astimezone(timezone(timedelta(hours=-8))))
    assert not ok(datetime.now())  # a naive instant cannot be compared: refused


def test_a_decision_dated_before_its_proposal_is_refused(panel: dict) -> None:
    reviewers, policy, request, _, _ = _bundle(panel, 1, 1)
    future = (datetime.now(UTC).replace(microsecond=0) + timedelta(minutes=2)).strftime(
        "%Y-%m-%dT%H:%M:%SZ"
    )
    proposal = issue_receipt(
        panel["agent"],
        principal_did=policy.principal,
        action=_proposal_action(policy, request),
        issued_at=future,
    )
    decision = decide(
        reviewers[0], proposal, policy, decision="approve", expires=_in(minutes=10).isoformat()
    )
    result = preflight(
        proposal, decision, [vote(reviewers[0], decision)], policy, request, at=_in(minutes=5)
    )
    assert not result.ok and result.stage == "time"


# --- legacy M-of-N quorum -------------------------------------------------------------------


def test_legacy_quorum_threshold_is_between_one_and_the_trusted_set() -> None:
    gesture = _gesture()
    trusted = {Identity.generate().did for _ in range(2)}
    for m in (0, 3, True):
        result = verify_quorum(gesture, m=m, trusted=trusted)
        assert not result.ok and result.stage == "quorum" and result.detail == "invalid threshold"


def test_legacy_quorum_counts_distinct_trusted_witnesses() -> None:
    gesture = _gesture()
    panel = [Identity.generate() for _ in range(3)]
    stranger = Identity.generate()
    trusted = {p.did for p in panel}
    add_witness(gesture, panel[0])
    add_witness(gesture, panel[0])  # the same reviewer twice is one vote
    add_witness(gesture, stranger)  # not trusted
    assert verify_quorum(gesture, m=1, trusted=trusted).ok
    assert not verify_quorum(gesture, m=2, trusted=trusted).ok
    add_witness(gesture, panel[1])
    result = verify_quorum(gesture, m=2, trusted=trusted)
    assert result.ok and result.valid_count == 2
    assert not verify_quorum(gesture, m=3, trusted=trusted).ok
