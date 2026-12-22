"""Regression tests for the independent review of the post-quantum work.

H1: a co-signature's own `pub` is never trusted or pinned, whatever
`pq_trust_inline_pub` says (exact and legacy paths). DESIGN 9: an inline-only
receipt key is pinned only on explicit trust, and an unknown key is not an inline
key. L1: pins are all-or-nothing, the reservation write included. L2: a rejected
verdict is never reported verified. L3: `Executor.reserve` rejects deep input
instead of raising. L4: the owner terminal says it cannot complete a
`pq-required` panel, and fails with a message, not a traceback."""

from __future__ import annotations

import copy
import json
import sqlite3
import sys
from dataclasses import asdict
from pathlib import Path
from typing import Any

import pytest
from pq_support import Bundle, ed25519, ml_dsa, require_pq
from test_pq_legacy import R1, R2, R3, TRUSTED, Panel

from sm_oversight import verify_quorum
from sm_oversight.exact import _vote_bytes, preflight
from sm_oversight.executor import Executor
from sm_oversight.pq import (
    COSIGNATURE_MEMBER,
    ROLE_VOTE,
    ROLE_WITNESS,
    PinStage,
    cosignature_container,
    pq_issuer_key_resolver,
    status_line,
)
from sm_oversight.quorum import witness_bytes
from sm_oversight.verify import inspect_legacy


@pytest.fixture
def b() -> Bundle:
    require_pq()
    return Bundle()


@pytest.fixture
def panel() -> Panel:
    require_pq()
    return Panel()


def store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def kid_of(signer: Any) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def check(b: Bundle, **kw: Any) -> Any:
    p, d, votes, policy, req = b.parts()
    votes = kw.pop("votes", votes)
    return preflight(p, d, votes, policy, req, at=b.now, **kw)


def relay_votes(b: Bundle, attacker: Any, who: tuple[Any, ...]) -> list[dict[str, Any]]:
    """The bundle's votes with the sidecars of ``who`` replaced by one made with
    ``attacker`` and naming it in ``pub``. Needs only public data: no Ed25519
    forgery."""
    votes = copy.deepcopy(b.votes)
    for entry in votes:
        if entry["signer"] in {i.did for i in who}:
            message = _vote_bytes(b.decision, entry["signer"])
            entry[COSIGNATURE_MEMBER] = cosignature_container(
                ROLE_VOTE, entry["signer"], message, attacker
            )
    return votes


def relay_witnesses(approval: dict[str, Any], attacker: Any) -> dict[str, Any]:
    """Every witness entry given a sidecar made with ONE attacker key."""
    approval = copy.deepcopy(approval)
    body = witness_bytes(approval)
    for entry in approval["evidence"]["witness_signatures"]:
        entry[COSIGNATURE_MEMBER] = cosignature_container(
            ROLE_WITNESS, entry["witness_did"], body, attacker
        )
    return approval


# ── H1, exact path ───────────────────────────────────────────────────────────


def test_relay_vote_sidecar_never_verifies_with_trust_inline_pub(b: Bundle) -> None:
    """The review's case: votes that are Ed25519-only (0.3 style) get a sidecar
    from a relay. (Replacing a genuine sidecar gives the same bytes.)"""
    attacker = ml_dsa("relay")
    votes = relay_votes(b, attacker, (b.owner, b.second))
    r = check(b, votes=votes, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert not r.ok and r.stage == "pq_signature"
    assert r.pq_checks[-1].role == "vote" and r.pq_checks[-1].reason == "key-untrusted"
    assert r.pq_status != "verified"
    r = check(b, votes=votes, pq_policy="pq-required", pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "pq_signature"


def test_relay_vote_sidecar_is_never_pinned(b: Bundle) -> None:
    attacker = ml_dsa("relay")
    s = store()
    votes = relay_votes(b, attacker, (b.second,))
    r = check(b, votes=votes, pq_binding_store=s, pq_pin_new=True, pq_trust_inline_pub=True)
    # Accepted on Ed25519 under `auto` (the second vote is not-checked), and the
    # relay's key is pinned to nobody.
    assert r.ok and r.pq_checks[-1].reason == "key-untrusted"
    assert s.get(b.second.did) is None
    # The genuine vote of that reviewer is not locked out.
    r = check(b, pq_key_resolver=b.resolver, pq_binding_store=s, pq_pin_new=True)
    assert r.ok and r.pq_status == "verified"
    assert s.get(b.second.did).kid == kid_of(b.pq[b.second.did])


def test_relay_sidecar_on_both_votes_pins_nothing_for_reviewers(b: Bundle) -> None:
    attacker = ml_dsa("relay")
    s = store()
    votes = relay_votes(b, attacker, (b.owner, b.second))
    check(b, votes=votes, pq_binding_store=s, pq_pin_new=True, pq_trust_inline_pub=True)
    for did in (b.owner.did, b.second.did):
        pin = s.get(did)
        assert pin is None or pin.kid != kid_of(attacker)


# ── H1, legacy path ──────────────────────────────────────────────────────────


def test_one_relay_key_on_two_ed25519_only_witnesses(panel: Panel) -> None:
    """The review's case: R2 and R3 witnessed with Ed25519 only; a relay adds a
    sidecar to each with ONE key of its own."""
    attacker = ml_dsa("relay")
    approval = relay_witnesses(panel.approval([(R2, False), (R3, False)]), attacker)
    s = store()
    q = verify_quorum(
        approval,
        m=2,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=pq_issuer_key_resolver({R1.did: [_multikey(panel.pq[R1.did])]}),
        pq_binding_store=s,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    assert not q.ok and q.valid_count == 0 and q.pq_rejected_witnesses == 2
    assert s.get(R2.did) is None and s.get(R3.did) is None
    q = verify_quorum(
        approval,
        m=2,
        trusted=TRUSTED,
        pq_binding_store=s,
        pq_trust_inline_pub=True,
        pq_pin_new=True,
    )
    # `auto`: counted on Ed25519, reported not-checked, and nothing pinned for them.
    assert q.ok and q.pq_status == "not-checked"
    assert s.get(R2.did) is None and s.get(R3.did) is None
    res = inspect_legacy(
        panel.executed(approval),
        approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        pq_policy="pq-required",
        pq_trust_inline_pub=True,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    assert not res.ok and res.stage == "quorum"
    assert s.get(R2.did) is None and s.get(R3.did) is None


# ── DESIGN 9: receipts ───────────────────────────────────────────────────────


def test_forged_receipt_key_is_not_pinned_without_explicit_trust(panel: Panel) -> None:
    from sm_oversight import add_witness, build_oversight_approval

    forger_key = ml_dsa("forger")
    forged = build_oversight_approval(
        R1,
        principal_did="did:key:z6MkhaXgBZDvotDkL5257faiztiGiC2QtKLGpbnnEGta2doK",
        agent_did=ed25519("agent").did,
        reviews_receipt_id="00000000-0000-4000-8000-000000000001",
        action_category="purchase",
        grant_expires_at="2099-01-01T00:00:00Z",
        pq_signer=forger_key,
    )
    add_witness(forged, R2)
    s = store()
    q = verify_quorum(forged, m=1, trusted=TRUSTED, pq_binding_store=s, pq_pin_new=True)
    assert q.ok and q.pq_checks[0].key_source == "inline" and s.get(R1.did) is None
    genuine = panel.approval([(R2, False)])
    q = verify_quorum(genuine, m=1, trusted=TRUSTED, pq_binding_store=s, pq_pin_new=True)
    assert q.ok and s.get(R1.did) is None
    q = verify_quorum(
        genuine,
        m=1,
        trusted=TRUSTED,
        pq_binding_store=s,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    # Trust on first use, chosen by the verifier.
    assert q.ok and s.get(R1.did).kid == kid_of(panel.pq[R1.did])


def test_unknown_receipt_key_is_not_an_inline_key(panel: Panel) -> None:
    approval = panel.approval([(R2, False)])
    knows_nobody = lambda d, a, k: None  # noqa: E731
    q = verify_quorum(approval, m=1, trusted=TRUSTED, pq_key_resolver=knows_nobody)
    assert q.ok and q.pq_status == "not-checked" and q.pq_reason == "key-untrusted"
    q = verify_quorum(
        approval, m=1, trusted=TRUSTED, pq_policy="pq-required", pq_key_resolver=knows_nobody
    )
    assert not q.ok and q.stage == "pq_signature"
    # Trust on first use needs a resolver that can say "enrolled": a bare one is
    # refused outright.
    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        verify_quorum(
            approval,
            m=1,
            trusted=TRUSTED,
            pq_policy="pq-required",
            pq_key_resolver=knows_nobody,
            pq_trust_inline_pub=True,
        )
    # With an issuer-aware resolver that lists nobody, the receipt's key counts; the
    # Ed25519-only witness still has no post-quantum signature, so the quorum is short.
    q = verify_quorum(
        approval,
        m=1,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=pq_issuer_key_resolver({}),
        pq_trust_inline_pub=True,
    )
    assert q.pq_checks[0].accepted and q.pq_checks[0].key_source == "inline"
    assert not q.ok and q.stage == "quorum"


# ── L1: all-or-nothing pins ──────────────────────────────────────────────────


def test_commit_checks_every_subject_before_writing(b: Bundle) -> None:
    from sm_signing import SigAlg

    s = store()
    stage = PinStage(s)
    stage.pin(b.agent.did, SigAlg.ML_DSA_65, kid_of(b.pq[b.agent.did]))
    stage.pin(b.owner.did, SigAlg.ML_DSA_65, kid_of(b.pq[b.owner.did]))
    s.pin(b.owner.did, SigAlg.ML_DSA_65, kid_of(ml_dsa("someone else")))
    assert stage.commit() is not None
    assert s.get(b.agent.did) is None


def test_failed_reservation_write_leaves_no_pin(b: Bundle, tmp_path: Path) -> None:
    path = str(tmp_path / "x.db")
    s = store()
    ex = Executor(
        path,
        b.policy,
        b.executor,
        pq_key_resolver=b.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    with sqlite3.connect(path) as db:
        db.execute(
            "CREATE TRIGGER refuse BEFORE INSERT ON uses "
            "BEGIN SELECT RAISE(ABORT, 'simulated write failure'); END"
        )
    p, d, votes, _, req = b.parts()
    with pytest.raises(sqlite3.Error):
        ex.reserve(p, d, votes, req)
    assert all(s.get(i.did) is None for i in (b.agent, b.owner, b.second))


# ── L2: a rejected verdict is never reported verified ────────────────────────


def test_rejected_exact_verdict_is_never_reported_verified(b: Bundle) -> None:
    r = check(b, votes=b.votes[:1], pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "quorum"
    assert all(c.status == "verified" for c in r.pq_checks)  # per record: the truth
    assert r.pq_status == "not-checked" and r.pq_reason == "verdict-rejected"
    assert r.pq_verified is None
    line = status_line(r)
    assert line.startswith("verdict REJECTED") and "signatures verified" not in line


def test_rejected_quorum_is_never_reported_verified(panel: Panel) -> None:
    approval = panel.approval([(R2, True), (R3, False)])
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
    )
    assert not q.ok and q.pq_rejected_witnesses == 1
    assert q.pq_status == "not-checked" and q.pq_reason == "verdict-rejected"
    assert "signatures verified" not in status_line(q)


# ── L3: deep input to reserve ────────────────────────────────────────────────


def test_reserve_rejects_deeply_nested_outgoing(tmp_path: Path) -> None:
    plain = Bundle(hybrid=False)
    ex = Executor(str(tmp_path / "x.db"), plain.policy, plain.executor)
    deep: Any = 0
    for _ in range(200_000):
        deep = [deep]
    p, d, votes, _, _ = plain.parts()
    r = ex.reserve(p, d, votes, {"payload": deep})
    assert not r.ok and r.stage == "evidence"
    assert ex.reserve(*plain.parts()[:3], dict(plain.request)).ok


# ── L4: the owner terminal ───────────────────────────────────────────────────


class _Tty:
    def isatty(self) -> bool:
        return True


def _terminal_files(b: Bundle, tmp_path: Path) -> list[str]:
    (tmp_path / "proposal.json").write_text(json.dumps(b.proposal))
    policy = asdict(b.policy)
    policy["reviewers"] = list(policy["reviewers"])
    (tmp_path / "policy.json").write_text(json.dumps(policy))
    (tmp_path / "key.pem").write_text("not read")
    return [
        "owner",
        str(tmp_path / "proposal.json"),
        str(tmp_path / "policy.json"),
        str(tmp_path / "key.pem"),
        "--output",
        str(tmp_path / "out.json"),
    ]


def test_owner_terminal_refuses_to_sign_under_pq_required(
    b: Bundle, tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from sm_oversight import owner

    keys = {i.did: _multikey(b.pq[i.did]) for i in (b.agent,)}
    (tmp_path / "keys.json").write_text(json.dumps(keys))
    argv = _terminal_files(b, tmp_path) + [
        "--pq-policy",
        "pq-required",
        "--pq-keys",
        str(tmp_path / "keys.json"),
    ]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(sys, "stdin", _Tty())
    monkeypatch.setattr("builtins.input", lambda: pytest.fail("must not prompt"))
    with pytest.raises(SystemExit) as exc:
        owner.main()
    assert "cannot complete this panel under --pq-policy pq-required" in str(exc.value.code)
    assert "Ed25519 only" in str(exc.value.code)
    assert "proposal: post-quantum signatures verified" in capsys.readouterr().err
    assert not (tmp_path / "out.json").exists()


def test_owner_terminal_bad_inputs_end_with_a_message(
    b: Bundle, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from sm_oversight import owner

    (tmp_path / "keys.json").write_text(json.dumps({b.agent.did: "zNotAKey"}))
    argv = _terminal_files(b, tmp_path) + ["--pq-keys", str(tmp_path / "keys.json")]
    monkeypatch.setattr(sys, "argv", argv)
    monkeypatch.setattr(sys, "stdin", _Tty())
    with pytest.raises(SystemExit) as exc:
        owner.main()
    assert str(exc.value.code).startswith("--pq-keys: bad key for ")
    # A proposal the post-quantum policy rejects: a message, not a traceback.
    argv = _terminal_files(b, tmp_path) + ["--pq-policy", "pq-required"]
    monkeypatch.setattr(sys, "argv", argv)
    with pytest.raises(SystemExit) as exc:
        owner.main()
    assert "post-quantum signature rejected" in str(exc.value.code)


def _multikey(signer: Any) -> str:
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))
