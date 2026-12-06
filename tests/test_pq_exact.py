"""Post-quantum verification on the exact-action path: preflight, inspect_outcome,
Executor.reserve and the owner review. Policies, forgeries, issuer-aware keys,
pin-last, and the same policy on every record."""

from __future__ import annotations

import copy
import json
from dataclasses import replace
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pq_support import Bundle, container, ed25519, flip_sig, ml_dsa, require_pq, resign

from sm_oversight.exact import decide, inspect_outcome, preflight, record_outcome, vote
from sm_oversight.executor import Executor
from sm_oversight.owner import review, review_report
from sm_oversight.pq import COSIGNATURE_MEMBER, issuer_key_resolver, status_line


@pytest.fixture
def b() -> Bundle:
    require_pq()
    return Bundle()


def check(b: Bundle, **kw: Any) -> Any:
    p, d, votes, policy, req = b.parts()
    p, d, votes = kw.pop("p", p), kw.pop("d", d), kw.pop("votes", votes)
    return preflight(p, d, votes, policy, req, at=kw.pop("at", b.now), **kw)


def store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


# ── boundary: policies on a fully hybrid bundle ─────────────────────────────


def test_classical_ignores_the_containers(b: Bundle) -> None:
    r = check(b, pq_policy="classical")
    assert r.ok and r.pq_status == "not-checked" and r.pq_reason == "policy-classical"
    assert r.pq_present


def test_auto_without_keys_accepts_and_says_not_checked(b: Bundle) -> None:
    """Receipts with `pub` verify under their inline key; votes never trust their own
    `pub`, so without a resolver the bundle is NOT reported verified."""
    r = check(b)
    assert r.ok
    assert r.pq_status == "not-checked" and r.pq_reason == "key-untrusted"
    assert [c.status for c in r.pq_checks] == ["verified", "verified", "not-checked", "not-checked"]
    assert [c.key_source for c in r.pq_checks][:2] == ["inline", "inline"]
    assert "NOT checked" in status_line(r) and "verified" not in status_line(r).split("(")[0]


def test_pq_required_without_keys_rejects(b: Bundle) -> None:
    r = check(b, pq_policy="pq-required")
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "key-untrusted"


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_resolver_verifies_every_record(b: Bundle, policy: str) -> None:
    r = check(b, pq_policy=policy, pq_key_resolver=b.resolver)
    assert r.ok and r.stage == "verified"
    assert r.pq_status == "verified" and r.pq_key_source == "resolver" and r.pq_verified is True
    assert [c.role for c in r.pq_checks] == ["proposal", "decision", "vote", "vote"]
    assert status_line(r).startswith("post-quantum signatures verified")


def test_trust_inline_pub_counts_receipt_pub_never_vote_pub(b: Bundle) -> None:
    """`pq_trust_inline_pub` is trust on first use of a key the Ed25519 signer put
    in a receipt's signed body. A vote's sidecar is outside Ed25519, so its `pub`
    never counts, whatever the switch says."""
    r = check(b, pq_policy="pq-required", pq_trust_inline_pub=True)
    assert not r.ok and r.stage == "pq_signature"
    assert [(c.role, c.reason) for c in r.pq_checks][-1] == ("vote", "key-untrusted")
    reviewers_only = issuer_key_resolver(
        {i.did: b.pq[i.did].public_key_bytes() for i in (b.owner, b.second)}
    )
    r = check(b, pq_policy="pq-required", pq_key_resolver=reviewers_only, pq_trust_inline_pub=True)
    assert r.ok and r.pq_status == "verified" and r.pq_key_source == "inline"
    assert [c.key_source for c in r.pq_checks] == ["inline", "resolver", "resolver", "resolver"]


def test_legacy_bundle_without_containers(b: Bundle) -> None:
    plain = Bundle(hybrid=False)
    r = check(plain)
    assert r.ok and r.pq_status == "not-checked" and r.pq_reason == "no-container"
    assert not r.pq_present
    r = check(plain, pq_policy="pq-required", pq_key_resolver=plain.resolver)
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "no-container"


# ── forgeries on receipts (attacker can also forge or re-make Ed25519) ───────


def test_tampered_pq_signature_on_receipt(b: Bundle) -> None:
    p = copy.deepcopy(b.proposal)
    flip_sig(container(p)["signatures"][0])
    assert not check(b, p=p).ok  # Ed25519 covers the container
    p = resign(b.agent, p)
    for policy in ("auto", "pq-required"):
        r = check(b, p=p, pq_policy=policy, pq_key_resolver=b.resolver)
        assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "bad-signature"
    r = check(b, p=p)  # auto, key from the receipt's own pub: still checked, still bad
    assert not r.ok and r.pq_reason == "bad-signature"


def test_stripped_receipt_container(b: Bundle) -> None:
    d = copy.deepcopy(b.decision)
    del d["extensions"]
    assert not check(b, d=d).ok  # stripping breaks Ed25519
    d = resign(b.owner, d)  # re-made by its issuer without one: a legacy record
    votes = [vote(k, d, pq_signer=b.pq[k.did]) for k in (b.owner, b.second)]
    r = check(b, d=d, votes=votes, pq_key_resolver=b.resolver)
    assert r.ok and r.pq_status == "not-checked" and r.pq_reason == "no-container"
    assert r.pq_checks[1].role == "decision" and not r.pq_checks[1].present
    r = check(b, d=d, votes=votes, pq_policy="pq-required", pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "no-container"


def test_wrong_key_for_kid(b: Bundle) -> None:
    keys = {did: s.public_key_bytes() for did, s in b.pq.items()}
    keys[b.agent.did] = ml_dsa("someone else").public_key_bytes()
    for policy in ("auto", "pq-required"):
        r = check(b, pq_policy=policy, pq_key_resolver=issuer_key_resolver(keys))
        assert not r.ok and r.stage == "pq_signature"
        assert r.pq_reason in {"kid-mismatch", "key-conflict"}


def test_unknown_alg(b: Bundle) -> None:
    p = copy.deepcopy(b.proposal)
    container(p)["signatures"][0]["alg"] = "ml-dsa-99"
    p = resign(b.agent, p)
    r = check(b, p=p)
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "unknown-alg"


def test_malformed_container(b: Bundle) -> None:
    for bad in (None, [], {"v": 2, "signatures": []}, {"v": 1, "signatures": "x"}):
        p = copy.deepcopy(b.proposal)
        p["extensions"]["stellarminds.ai.hybrid_signatures"] = bad
        p = resign(b.agent, p)
        r = check(b, p=p)
        assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "malformed-container"


def test_missing_backend(b: Bundle, monkeypatch: pytest.MonkeyPatch) -> None:
    import sm_oversight.pq as pq

    monkeypatch.setattr(pq, "_load_verify_hybrid", lambda: None)
    r = check(b, pq_key_resolver=b.resolver)
    assert r.ok and r.pq_status == "not-checked" and r.pq_reason == "backend-unavailable"
    r = check(b, pq_policy="pq-required", pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "backend-unavailable"


# ── issuer-aware resolver ────────────────────────────────────────────────────


def test_key_trusted_for_one_issuer_does_not_verify_another(b: Bundle) -> None:
    """Issuer B's decision carries a valid ML-DSA signature made with issuer A's
    key (A = the agent, B = the owner). A resolver that holds both keys answers
    for B with B's key, so the decision is rejected."""
    a_key = b.pq[b.agent.did]
    forged = decide(
        b.owner,
        b.proposal,
        b.policy,
        decision="approve",
        expires=(b.now + timedelta(minutes=5)).isoformat(),
        pq_signer=a_key,
    )
    votes = [vote(k, forged, pq_signer=b.pq[k.did]) for k in (b.owner, b.second)]
    at = datetime.now(UTC)  # the forged decision was issued after b.now
    for policy in ("auto", "pq-required"):
        r = check(b, d=forged, votes=votes, at=at, pq_policy=policy, pq_key_resolver=b.resolver)
        assert not r.ok and r.stage == "pq_signature"
        assert r.pq_checks[-1].role == "decision" and r.pq_checks[-1].signer == b.owner.did
    # A resolver that ignored the issuer ("is it one of my keys?") would accept it:
    any_key = {s.public_key_bytes() for s in b.pq.values()}

    def careless(issuer: str, alg: str, kid: str) -> bytes | None:
        import hashlib

        return next((k for k in any_key if "sha256:" + hashlib.sha256(k).hexdigest() == kid), None)

    r = check(b, d=forged, votes=votes, at=at, pq_policy="pq-required", pq_key_resolver=careless)
    assert r.ok


def test_vote_signed_with_another_reviewers_key(b: Bundle) -> None:
    votes = [vote(b.owner, b.decision, pq_signer=b.pq[b.owner.did])]
    votes.append(vote(b.second, b.decision, pq_signer=b.pq[b.owner.did]))
    for policy in ("auto", "pq-required"):
        r = check(b, votes=votes, pq_policy=policy, pq_key_resolver=b.resolver)
        assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "kid-mismatch"


def test_resolver_is_asked_with_the_signer_of_each_record(b: Bundle) -> None:
    asked: list[str] = []

    def resolver(issuer: str, alg: str, kid: str) -> bytes | None:
        asked.append(issuer)
        return b.resolver(issuer, alg, kid)  # type: ignore[no-any-return]

    assert check(b, pq_key_resolver=resolver).ok
    assert asked == [b.agent.did, b.owner.did, b.owner.did, b.second.did]


def test_resolver_that_raises_rejects(b: Bundle) -> None:
    def broken(issuer: str, alg: str, kid: str) -> bytes | None:
        raise RuntimeError("down")

    r = check(b, pq_key_resolver=broken)
    assert not r.ok and r.pq_reason == "resolver-error"


# ── votes: the sidecar carrier ───────────────────────────────────────────────


def test_tampered_vote_pq_signature(b: Bundle) -> None:
    votes = copy.deepcopy(b.votes)
    flip_sig(votes[1][COSIGNATURE_MEMBER]["signatures"][0])
    r = check(b, votes=votes, pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "bad-signature"


def test_stripped_vote_sidecar(b: Bundle) -> None:
    """The consequence of the sidecar carrier: stripping it leaves a valid Ed25519
    vote. `auto` then rests on Ed25519 and says so; `pq-required` rejects."""
    votes = copy.deepcopy(b.votes)
    del votes[1][COSIGNATURE_MEMBER]
    r = check(b, votes=votes, pq_key_resolver=b.resolver)
    assert r.ok and r.pq_status == "not-checked" and r.pq_reason == "no-container"
    r = check(b, votes=votes, pq_policy="pq-required", pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "pq_signature"


def test_substituted_vote_sidecar_is_never_reported_verified(b: Bundle) -> None:
    """Anyone can replace a vote's sidecar with one made by their own ML-DSA key and
    naming it in `pub` (no Ed25519 forgery needed). That key is vouched for by
    nobody, so it never verifies the vote."""
    mallory = ml_dsa("mallory")
    votes = copy.deepcopy(b.votes)
    fake = vote(b.second, b.decision, pq_signer=mallory)
    votes[1][COSIGNATURE_MEMBER] = fake[COSIGNATURE_MEMBER]
    r = check(b, votes=votes)
    assert r.ok and r.pq_status == "not-checked" and r.pq_reason == "key-untrusted"
    r = check(b, votes=votes, pq_key_resolver=b.resolver)
    assert not r.ok and r.pq_reason in {"kid-mismatch", "key-conflict"}


def test_vote_sidecar_cannot_move_between_reviewers(b: Bundle) -> None:
    votes = copy.deepcopy(b.votes)
    votes[1][COSIGNATURE_MEMBER] = copy.deepcopy(votes[0][COSIGNATURE_MEMBER])
    r = check(b, votes=votes, pq_policy="pq-required", pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "pq_signature"


def test_vote_sidecar_hostile_shapes_never_raise(b: Bundle) -> None:
    deep: Any = 0
    for _ in range(200):
        deep = [deep]
    for bad in (None, 7, "x", [], {"v": 1, "signatures": [deep]}, {"v": 1, "signatures": [1] * 99}):
        votes = copy.deepcopy(b.votes)
        votes[0][COSIGNATURE_MEMBER] = bad
        r = check(b, votes=votes, pq_key_resolver=b.resolver)
        assert not r.ok and r.stage in {"pq_signature", "evidence"}


def test_overlong_issuer_is_refused_before_decoding(b: Bundle) -> None:
    p = copy.deepcopy(b.proposal)
    p["issuer_did"] = "did:key:z" + "1" * 100_000
    r = check(b, p=p)
    assert not r.ok and r.stage == "receipt"


# ── pins: written last, only for an accepted verdict ─────────────────────────


def test_pin_new_pins_every_signer_on_success(b: Bundle) -> None:
    s = store()
    r = check(b, pq_key_resolver=b.resolver, pq_binding_store=s, pq_pin_new=True)
    assert r.ok
    assert all(s.get(i.did) is not None for i in (b.agent, b.owner, b.second))
    assert s.get(b.executor.did) is None


@pytest.mark.parametrize("breaker", ["time", "request", "quorum", "policy"])
def test_rejected_bundle_leaves_no_pin(b: Bundle, breaker: str) -> None:
    s = store()
    p, d, votes, policy, req = b.parts()
    at = b.now
    if breaker == "time":
        at = b.now + timedelta(hours=1)
    elif breaker == "request":
        req = {**req, "payee": "carrier:b"}
    elif breaker == "quorum":
        votes = votes[:1]
    else:
        policy = replace(policy, revision="r2")
    r = preflight(
        p,
        d,
        votes,
        policy,
        req,
        at=at,
        pq_key_resolver=b.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    assert not r.ok
    assert all(s.get(i.did) is None for i in (b.agent, b.owner, b.second))


def test_never_pins_without_pin_new(b: Bundle) -> None:
    s = store()
    assert check(b, pq_key_resolver=b.resolver, pq_binding_store=s).ok
    assert s.get(b.agent.did) is None


def test_pin_makes_auto_strict_for_that_signer(b: Bundle) -> None:
    s = store()
    assert check(b, pq_key_resolver=b.resolver, pq_binding_store=s, pq_pin_new=True).ok
    plain = Bundle(hybrid=False)  # same identities, no containers
    r = preflight(*plain.parts(), at=plain.now, pq_binding_store=s)
    assert not r.ok and r.stage == "pq_signature" and r.pq_checks[-1].pin_required
    # The pinned key is enough on its own afterwards (no resolver).
    assert check(b, pq_binding_store=s).pq_status == "verified"


def test_pin_conflict_rejects(b: Bundle) -> None:
    s = store()
    other = ml_dsa("other agent key")
    from sm_signing import SigAlg, key_id

    s.pin(b.agent.did, SigAlg.ML_DSA_65, key_id(other.public_key_bytes()))
    r = check(b, pq_key_resolver=b.resolver, pq_binding_store=s)
    assert not r.ok and r.stage == "pq_signature"


# ── every path gets the policy ───────────────────────────────────────────────


def test_inspect_outcome_applies_the_policy_to_bundle_and_outcome(b: Bundle) -> None:
    p, d, votes, policy, req = b.parts()
    plain_outcome = record_outcome(
        b.executor, policy, p, d, req, state="succeeded", provider_ref=""
    )
    hybrid_outcome = record_outcome(
        b.executor,
        policy,
        p,
        d,
        req,
        state="succeeded",
        provider_ref="",
        pq_signer=b.pq[b.executor.did],
    )
    kw: dict[str, Any] = {"pq_policy": "pq-required", "pq_key_resolver": b.resolver}
    r = inspect_outcome(hybrid_outcome, p, d, votes, policy, req, reserved_at=b.now, **kw)
    assert r.ok and r.stage == "succeeded" and r.pq_status == "verified"
    assert [c.role for c in r.pq_checks][-1] == "outcome"
    r = inspect_outcome(plain_outcome, p, d, votes, policy, req, reserved_at=b.now, **kw)
    assert not r.ok and r.stage == "pq_signature"
    s = store()
    r = inspect_outcome(
        plain_outcome,
        p,
        d,
        votes,
        policy,
        req,
        reserved_at=b.now,
        pq_policy="pq-required",
        pq_key_resolver=b.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    assert not r.ok and s.get(b.agent.did) is None  # rejected at the last record: no pin
    plain = Bundle(hybrid=False)
    r = inspect_outcome(hybrid_outcome, *plain.parts(), reserved_at=b.now, **kw)
    assert not r.ok


def test_executor_applies_its_policy(b: Bundle, tmp_path: Any) -> None:
    plain = Bundle(hybrid=False)
    strict = Executor(
        str(tmp_path / "a"),
        b.policy,
        b.executor,
        pq_policy="pq-required",
        pq_key_resolver=b.resolver,
    )
    r = strict.reserve(*plain.parts()[:3], plain.request)
    assert not r.ok and r.stage == "pq_signature"
    r = strict.reserve(*b.parts()[:3], b.request)
    assert r.ok and r.stage == "reserved" and r.pq_status == "verified"
    default = Executor(str(tmp_path / "b"), b.policy, b.executor)
    r = default.reserve(*plain.parts()[:3], plain.request)
    assert r.ok and r.pq_status == "not-checked"
    with pytest.raises(ValueError):
        Executor(str(tmp_path / "c"), b.policy, b.executor, pq_policy="strict")


def test_executor_pins_only_when_it_reserves(b: Bundle, tmp_path: Any) -> None:
    s = store()
    runtime = Executor(
        str(tmp_path / "db"),
        b.policy,
        b.executor,
        pq_key_resolver=b.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    p, d, votes, _, req = b.parts()
    assert not runtime.reserve(p, d, votes, {**req, "fare": 1}).ok
    assert s.get(b.agent.did) is None
    assert runtime.reserve(p, d, votes, req).ok
    assert s.get(b.agent.did) is not None


def test_executor_pin_conflict_reserves_nothing(b: Bundle, tmp_path: Any) -> None:
    from sm_signing import SigAlg, key_id

    s = store()
    runtime = Executor(
        str(tmp_path / "db"),
        b.policy,
        b.executor,
        pq_key_resolver=b.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )

    class Racing:
        """A store another worker pins into between the check and the write."""

        def get(self, subject: str) -> Any:
            return s.get(subject)

        def pin(self, subject: str, alg: Any, kid: str, *, pub: str | None = None) -> Any:
            if subject == b.owner.did and s.get(subject) is None:
                s.pin(subject, SigAlg.ML_DSA_65, key_id(ml_dsa("x").public_key_bytes()))
            return s.pin(subject, alg, kid, pub=pub)

    runtime = Executor(
        str(tmp_path / "db2"),
        b.policy,
        b.executor,
        pq_key_resolver=b.resolver,
        pq_binding_store=Racing(),
        pq_pin_new=True,
    )
    p, d, votes, _, req = b.parts()
    r = runtime.reserve(p, d, votes, req)
    assert not r.ok and r.stage == "pq_signature"
    from sm_arp import chain_link

    assert runtime.lookup(chain_link(p)) is None


def test_owner_review_applies_the_policy(b: Bundle) -> None:
    plain = Bundle(hybrid=False)
    assert '"fare": 43200' in review(plain.proposal, plain.policy)
    with pytest.raises(ValueError, match="post-quantum"):
        review(plain.proposal, plain.policy, pq_policy="pq-required", pq_key_resolver=b.resolver)
    text, result = review_report(
        b.proposal, b.policy, pq_policy="pq-required", pq_key_resolver=b.resolver
    )
    assert json.loads(text)["request"] == b.request and result.pq_status == "verified"
    _, result = review_report(plain.proposal, plain.policy)
    assert "no post-quantum signature" in status_line(result)
    for hostile in ({}, {"issuer_did": 5}, {"issuer_did": "did:key:z" + "1" * 10_000}):
        with pytest.raises(ValueError):
            review(hostile, b.policy)


# ── argument errors raise; they are not verdicts ─────────────────────────────


@pytest.mark.parametrize(
    "kw",
    [
        {"pq_policy": "strict"},
        {"pq_policy": None},
        {"pq_pin_new": True},
        {"pq_trust_inline_pub": 1},
        {"pq_policy": "classical", "pq_trust_inline_pub": True},
        {"pq_key_resolver": "not callable"},
        {"pq_binding_store": object()},
    ],
)
def test_bad_arguments_raise(kw: dict[str, Any]) -> None:
    plain = Bundle(hybrid=False)
    with pytest.raises((ValueError, TypeError)):
        preflight(*plain.parts(), at=plain.now, **kw)


def test_classical_policy_needs_no_extra_and_reports_nothing(b: Bundle) -> None:
    owner = ed25519("owner")
    assert owner.did == b.owner.did
    r = check(b, pq_policy="classical")
    assert r.ok and all(c.reason == "policy-classical" for c in r.pq_checks)


def test_cli_key_file_is_issuer_aware(b: Bundle, tmp_path: Any) -> None:
    from sm_signing import multikey_encode

    from sm_oversight.owner import load_pq_keys

    signer = b.pq[b.agent.did]
    path = tmp_path / "keys.json"
    path.write_text(
        json.dumps({b.agent.did: multikey_encode(signer.alg, signer.public_key_bytes())})
    )
    resolver = load_pq_keys(path)
    assert resolver(b.agent.did, "ml-dsa-65", "x") == signer.public_key_bytes()
    assert resolver(b.owner.did, "ml-dsa-65", "x") is None
    path.write_text(json.dumps({"did:key:z" + "1" * 100: "z"}))
    with pytest.raises(SystemExit):
        load_pq_keys(path)
