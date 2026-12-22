import base64
from concurrent.futures import ThreadPoolExecutor
from dataclasses import replace
from datetime import UTC, datetime, timedelta

import pytest
from sm_arp import (
    Identity,
    build_action,
    canonical_bytes,
    chain_link,
    issue_receipt,
    verify_receipt,
)

from sm_oversight import verify_oversight
from sm_oversight.exact import (
    PROPOSAL_LABEL,
    VERSION,
    Policy,
    decide,
    inspect_outcome,
    preflight,
    propose,
    record_outcome,
    vote,
)
from sm_oversight.executor import Executor


@pytest.fixture
def bundle():
    owner, agent, executor, second = (Identity.generate() for _ in range(4))
    policy = Policy(owner.did, agent.did, executor.did, "book/1", (owner.did, second.did), 2, "r1")
    req = {"fare": 43200, "currency": "USD", "payee": "airline:a"}
    proposal = propose(agent, policy, req, summary="Book")
    decision = decide(
        owner,
        proposal,
        policy,
        decision="approve",
        expires=(datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
    )
    votes = [vote(key, decision) for key in (owner, second)]
    return owner, executor, policy, req, proposal, decision, votes


def test_exact_and_hostile(bundle):
    owner, executor, pol, req, p, d, votes = bundle
    now = datetime.now(UTC)

    def check(prop=p, decision=d, signatures=votes, policy=pol, outgoing=req, at=now):
        return preflight(prop, decision, signatures, policy, outgoing, at=at).ok

    assert check() and verify_receipt(d).ok
    assert not check(outgoing={**req, "payee": "airline:b"})
    assert not check(prop={**p, "signature": "AA=="})
    assert not check(decision={**d, "signature": "AA=="})
    assert not check(signatures=[{"signer": owner.did, "signature": d["signature"]}, votes[1]])
    assert not check(signatures=votes[:1])
    assert not check(signatures=[votes[0], votes[0]])
    assert not check(policy=replace(pol, executor=Identity.generate().did))
    assert not check(at=now + timedelta(hours=1))
    assert not check(prop={})
    assert not check(decision=decide(owner, p, pol, decision="deny", expires=now.isoformat()))
    with pytest.warns(DeprecationWarning):
        legacy = verify_oversight(p, d, required_m=0, trusted_reviewers=set())
    assert not legacy.ok and legacy.stage == "legacy_denied"
    for threshold in (0, -1, True, 3):
        with pytest.raises(ValueError):
            replace(pol, threshold=threshold)
    receipt = record_outcome(executor, pol, p, d, req, state="unknown", provider_ref="")
    assert inspect_outcome(receipt, p, d, votes, pol, req, reserved_at=now).stage == "unknown"
    assert not inspect_outcome(
        {**receipt, "signature": "AA=="}, p, d, votes, pol, req, reserved_at=now
    ).ok


def test_reservation_races_and_restart(tmp_path, bundle):
    _, identity, policy, req, p, d, votes = bundle
    path = str(tmp_path / "db")
    runtime = Executor(path, policy, identity)

    def reserve(_):
        return runtime.reserve(p, d, votes, req).ok

    with ThreadPoolExecutor(4) as workers:
        assert sum(workers.map(reserve, range(8))) == 1
    key = chain_link(p)
    assert not runtime.withdraw(key)
    sent = []

    def send(op, body, token):
        sent.append((op, body, token))

    assert not runtime.dispatch(key, "cancel/1", req, send)
    assert not runtime.dispatch(key, policy.operation, {**req, "fare": 1}, send)
    assert not sent
    assert runtime.dispatch(key, policy.operation, req, send)
    assert not runtime.dispatch(key, policy.operation, req, send)
    assert len(sent) == 1
    with pytest.raises(ValueError):
        Executor(path, policy, Identity.generate())
    recovered = Executor(path, policy, identity)
    assert recovered.lookup(key) == ("submitted", None)
    assert not recovered.reserve(p, d, votes, req).ok
    assert recovered.transition(key, "submitted", "unknown")
    assert recovered.transition(key, "unknown", "succeeded", "confirmation")
    assert recovered.lookup(key) == ("succeeded", "confirmation")
    with pytest.raises(ValueError):
        recovered.transition(key, "succeeded", "reserved")
    fresh = Executor(str(tmp_path / "other"), policy, identity)
    assert fresh.withdraw(key)
    assert fresh.reserve(p, d, votes, req).stage == "withdrawn"


def test_wire_limits():
    from sm_oversight.wire import parse_bundle

    assert parse_bundle(b'{"price":[43200]}') == {"price": [43200]}
    for bad in (
        b'{"a":1,"a":2}',
        b"[]",
        b'{"a":1.2}',
        b"x" * 262145,
        b'{"a":' + b"[" * 40 + b"0" + b"]" * 40 + b"}",
    ):
        with pytest.raises(ValueError):
            parse_bundle(bad)


def test_separate_owner_review(bundle):
    from sm_oversight.owner import review

    _, _, policy, _, proposal, _, _ = bundle
    assert '"fare": 43200' in review(proposal, policy)
    with pytest.raises(ValueError):
        review(proposal, replace(policy, revision="other"))
    with pytest.raises(ValueError):
        review({**proposal, "signature": "AA=="}, policy)


def test_proposal_carries_the_arp_label(bundle):
    payload = bundle[4]["action"]["machine_payload"]
    assert payload["action_type_label"] == PROPOSAL_LABEL
    assert set(payload) == {"action_type_label", "version", "policy", "request"}


@pytest.mark.parametrize(
    ("label", "admitted"),
    [
        (PROPOSAL_LABEL, True),
        (None, False),
        ("something_else", False),
        ("Oversight_Proposal", False),
    ],
)
def test_preflight_reads_the_label(label, admitted):
    """Only the oversight label is admitted. A proposal without one, as 0.4.0 and
    earlier signed it, is not a valid ARP receipt (sm-arp 0.8 and later) and is
    refused at stage receipt."""
    owner, agent, executor, second = (Identity.generate() for _ in range(4))
    policy = Policy(owner.did, agent.did, executor.did, "book/1", (owner.did, second.did), 2, "r1")
    req = {"fare": 43200, "currency": "USD", "payee": "airline:a"}
    payload = {"action_type_label": label or "x", "version": VERSION}
    payload.update(policy=policy.digest(), request=req)
    proposal = issue_receipt(
        agent,
        principal_did=policy.principal,
        action=build_action(
            category="other", outcome="pending", human_summary="Book", machine_payload=payload
        ),
    )
    if label is None:  # signed as 0.4.0 did: no label, which sm-arp no longer issues
        del proposal["action"]["machine_payload"]["action_type_label"]
        body = canonical_bytes(proposal, include_signature=False)
        proposal["signature"] = base64.b64encode(agent.sign(body)).decode("ascii")
    decision = decide(
        owner,
        proposal,
        policy,
        decision="approve",
        expires=(datetime.now(UTC) + timedelta(minutes=5)).isoformat(),
    )
    votes = [vote(key, decision) for key in (owner, second)]
    result = preflight(proposal, decision, votes, policy, req, at=datetime.now(UTC))
    assert result.ok is admitted
    if label is None:
        assert result.stage == "receipt"
