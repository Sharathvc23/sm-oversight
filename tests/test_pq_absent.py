"""Without the ``pq`` extra the package imports and behaves as before. A record
that carries a container is accepted on Ed25519 under ``auto`` and reported
``not-checked`` / ``backend-unavailable``; ``pq-required`` rejects it; a pinned
signer is rejected under ``auto`` too; issuing with ``pq_signer`` raises.

These tests run with and without the extra: where it is installed, its absence
is simulated (in-process, and in a subprocess that blocks the import)."""

from __future__ import annotations

import json
import subprocess
import sys
import textwrap
from datetime import datetime
from typing import Any

import pytest
from pq_support import REPO, ed25519, load_vector, vector_policy

import sm_oversight.pq as pq
from sm_oversight import add_witness, build_oversight_approval, verify_quorum
from sm_oversight.exact import inspect_outcome, preflight, propose, vote
from sm_oversight.pq import PQUnavailableError


@pytest.fixture
def absent(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(pq, "_load_verify_hybrid", lambda: None)


def _booking() -> tuple[dict[str, Any], tuple[Any, ...], datetime]:
    v = load_vector("booking-hybrid.json")
    args = (v["proposal"], v["decision"], v["votes"], vector_policy(v), v["request"])
    return v, args, datetime.fromisoformat(v["at"])


def test_auto_accepts_and_says_backend_unavailable(absent: None) -> None:
    v, args, at = _booking()
    r = preflight(*args, at=at)
    assert r.ok and r.pq_present
    assert r.pq_status == "not-checked" and r.pq_reason == "backend-unavailable"
    assert r.pq_verified is None
    r = inspect_outcome(v["outcome"], *args, reserved_at=at)
    assert r.ok and r.pq_reason == "backend-unavailable"
    legacy = load_vector("legacy-hybrid.json")
    q = verify_quorum(legacy["approval"], m=3, trusted=set(legacy["trusted"]))
    assert q.ok and q.pq_status == "not-checked"


def test_pq_required_rejects(absent: None) -> None:
    _, args, at = _booking()
    r = preflight(*args, at=at, pq_policy="pq-required", pq_key_resolver=lambda *_: None)
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "backend-unavailable"


def test_pin_cannot_be_silently_undone(absent: None) -> None:
    class Store:
        def __init__(self, pinned: set[str]) -> None:
            self.pinned = pinned

        def get(self, subject: str) -> object | None:
            return object() if subject in self.pinned else None

        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            raise AssertionError("never written without the extra")

    v, args, at = _booking()
    r = preflight(*args, at=at, pq_binding_store=Store({v["proposal"]["issuer_did"]}))
    assert not r.ok and r.stage == "pq_signature" and r.pq_checks[0].pin_required
    assert preflight(*args, at=at, pq_binding_store=Store(set())).ok


def test_plain_records_need_nothing(absent: None) -> None:
    plain = load_vector("../booking.json")
    args = (
        plain["proposal"],
        plain["decision"],
        plain["votes"],
        vector_policy(plain),
        plain["request"],
    )
    r = preflight(*args, at=datetime.fromisoformat(plain["at"]))
    assert r.ok and r.pq_reason == "no-container"


def test_issuing_with_pq_signer_raises(absent: None) -> None:
    v, (p, d, _, policy, request), _ = _booking()
    agent = ed25519("agent")
    fake_signer: Any = object()
    with pytest.raises(PQUnavailableError):
        propose(
            agent,
            policy.__class__(**{**vars(policy), "agent": agent.did}),
            request,
            summary="x",
            pq_signer=fake_signer,
        )
    with pytest.raises(PQUnavailableError):
        vote(agent, d, pq_signer=fake_signer)
    approval = build_oversight_approval(
        agent,
        principal_did=agent.did,
        agent_did=agent.did,
        reviews_receipt_id="x",
        action_category="purchase",
        grant_expires_at="2099-01-01T00:00:00Z",
    )
    witness_pq: dict[str, Any] = {}
    with pytest.raises(PQUnavailableError):
        add_witness(approval, agent, pq_signer=fake_signer, witness_pq=witness_pq)
    assert "witness_signatures" not in approval.get("evidence", {}) and witness_pq == {}


def test_import_and_verify_never_import_the_extra() -> None:
    """In a fresh interpreter where ``sm_signing`` cannot be imported at all, the
    package imports, verifies plain and hybrid records under ``auto``, and rejects
    under ``pq-required``."""
    script = textwrap.dedent(
        f"""
        import json, sys
        sys.modules["sm_signing"] = None  # any import of it now raises ImportError
        sys.path.insert(0, {str(REPO / "tests")!r})
        from datetime import datetime
        import sm_oversight
        from sm_oversight.exact import preflight
        from pq_support import load_vector, vector_policy
        assert not sm_oversight.pq_available()
        out = {{}}
        for name in ("booking-hybrid.json", "../booking.json"):
            v = load_vector(name)
            args = (v["proposal"], v["decision"], v["votes"], vector_policy(v), v["request"])
            at = datetime.fromisoformat(v["at"])
            a = preflight(*args, at=at)
            r = preflight(*args, at=at, pq_policy="pq-required", pq_key_resolver=lambda *_: None)
            out[name] = [a.ok, a.pq_reason, r.ok, r.stage]
        print(json.dumps(out))
        """
    )
    done = subprocess.run(
        [sys.executable, "-c", script], capture_output=True, text=True, check=True
    )
    out = json.loads(done.stdout)
    assert out["booking-hybrid.json"] == [True, "backend-unavailable", False, "pq_signature"]
    assert out["../booking.json"] == [True, "no-container", False, "pq_signature"]


def test_status_line_never_claims_verified_when_not_checked(absent: None) -> None:
    _, args, at = _booking()
    line = pq.status_line(preflight(*args, at=at))
    assert line.startswith("post-quantum signature present, NOT checked")


def test_trust_on_first_use_still_needs_an_issuer_aware_resolver() -> None:
    """The refusal is about the call, so it holds without the extra."""
    from sm_oversight.pq import PQ_ISSUER_AWARE_MARKER, PQContext, pq_issuer_key_resolver

    def bare(signer_did: str, alg: str, kid: str) -> bytes | None:
        return None

    with pytest.raises(ValueError, match="pq_issuer_key_resolver"):
        PQContext.of("auto", bare, None, True, False)
    setattr(bare, PQ_ISSUER_AWARE_MARKER, True)
    assert PQContext.of("auto", bare, None, True, False).trust_inline_pub is True
    assert PQContext.of("auto", pq_issuer_key_resolver({}), None, True, False).trust_inline_pub
