"""Trust on first use together with a key resolver (SPEC.md, "Post-quantum signatures").

``pq_trust_inline_pub=True`` lets a key that only a receipt's own ``pub`` carries
count for a signer the verifier has no key for. A caller-written resolver that
answers ``None`` for an enrolled signer's unknown ``kid`` cannot be told apart from
one that has never heard of the signer, so the switch would let an attacker who
holds the signer's Ed25519 key put their own ML-DSA key in place of the enrolled
one (accepted, counted under ``pq-required``, and pinned). The switch is therefore
honoured with a resolver only when the resolver is marked issuer-aware.
"""

from __future__ import annotations

from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from pq_support import Bundle, ml_dsa, multikey_of, require_pq
from test_pq_legacy import R1, R2, TRUSTED, Panel

from sm_oversight import PQ_ISSUER_AWARE_MARKER, pq_issuer_key_resolver, verify_quorum
from sm_oversight.exact import decide, preflight, propose, vote
from sm_oversight.executor import Executor
from sm_oversight.pq import issuer_key_resolver, status_line


@pytest.fixture
def b() -> Bundle:
    require_pq()
    return Bundle()


def store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


def attacked(b: Bundle) -> tuple[Any, ...]:
    """The agent's proposal re-made by someone holding the agent's Ed25519 key and an
    ML-DSA key of their own (named in the proposal's own ``pub``), then approved."""
    proposal = propose(b.agent, b.policy, b.request, summary="Book", pq_signer=ml_dsa("attacker"))
    expires = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    owner_pq = b.pq[b.owner.did]
    decision = decide(
        b.owner, proposal, b.policy, decision="approve", expires=expires, pq_signer=owner_pq
    )
    votes = [vote(k, decision, pq_signer=b.pq[k.did]) for k in (b.owner, b.second)]
    return proposal, decision, votes


def bare(b: Bundle) -> Any:
    """Knows every signer's key, and answers None for any other kid."""
    from sm_signing import key_id

    table = {did: s.public_key_bytes() for did, s in b.pq.items()}

    def resolve(signer_did: str, alg: str, kid: str) -> bytes | None:
        key = table.get(signer_did)
        return key if key is not None and key_id(key) == kid else None

    return resolve


# ── the attack, and the refusal ─────────────────────────────────────────────


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_trust_on_first_use_with_an_unmarked_resolver_raises(b: Bundle, policy: str) -> None:
    p, d, votes = attacked(b)
    s = store()
    with pytest.raises(ValueError, match="pq_issuer_key_resolver") as err:
        preflight(
            p,
            d,
            votes,
            b.policy,
            b.request,
            at=datetime.now(UTC),
            pq_policy=policy,
            pq_key_resolver=bare(b),
            pq_trust_inline_pub=True,
            pq_binding_store=s,
            pq_pin_new=True,
        )
    assert PQ_ISSUER_AWARE_MARKER in str(err.value)
    assert s.get(b.agent.did) is None


def test_every_entry_point_refuses_it(b: Bundle) -> None:
    with pytest.raises(ValueError, match="issuer-aware"):
        Executor("unused", b.policy, b.executor, pq_key_resolver=bare(b), pq_trust_inline_pub=True)
    require_pq()
    panel = Panel()
    with pytest.raises(ValueError, match="issuer-aware"):
        verify_quorum(
            panel.approval([(R2, True)]),
            m=1,
            trusted=TRUSTED,
            pq_key_resolver=lambda d, a, k: None,
            pq_trust_inline_pub=True,
        )


@pytest.mark.parametrize("marker", [1, "yes", object(), False, None])
def test_only_a_marker_that_is_true_counts(b: Bundle, marker: Any) -> None:
    resolver = bare(b)
    setattr(resolver, PQ_ISSUER_AWARE_MARKER, marker)
    p, d, votes = attacked(b)
    with pytest.raises(ValueError, match="issuer-aware"):
        preflight(
            p, d, votes, b.policy, b.request, at=datetime.now(UTC),
            pq_key_resolver=resolver, pq_trust_inline_pub=True,
        )  # fmt: skip


# ── what does not change ────────────────────────────────────────────────────


def test_an_unmarked_resolver_without_the_switch_is_unchanged(b: Bundle) -> None:
    p, d, votes = attacked(b)
    at = datetime.now(UTC)
    r = preflight(p, d, votes, b.policy, b.request, at=at, pq_key_resolver=bare(b))
    assert r.ok and r.pq_verified is None
    assert (r.pq_status, r.pq_reason) == ("not-checked", "key-untrusted")
    r = preflight(
        p, d, votes, b.policy, b.request, at=at, pq_policy="pq-required", pq_key_resolver=bare(b)
    )
    assert not r.ok and r.stage == "pq_signature"
    p, d, votes, policy, req = b.parts()
    r = preflight(
        p, d, votes, policy, req, at=b.now, pq_policy="pq-required", pq_key_resolver=bare(b)
    )
    assert r.ok and (r.pq_key_source, r.pq_verified) == ("resolver", True)


def test_trust_on_first_use_without_a_resolver_is_unchanged(b: Bundle) -> None:
    p, d, votes = attacked(b)
    s = store()
    r = preflight(
        p, d, votes, b.policy, b.request, at=datetime.now(UTC),
        pq_trust_inline_pub=True, pq_binding_store=s, pq_pin_new=True,
    )  # fmt: skip
    assert r.ok and r.pq_checks[0].key_source == "inline"
    assert s.get(b.agent.did) is not None


# ── the issuer-aware resolver ───────────────────────────────────────────────


def test_both_helpers_mark_what_they_build() -> None:
    assert getattr(pq_issuer_key_resolver({}), PQ_ISSUER_AWARE_MARKER) is True
    assert getattr(issuer_key_resolver({}), PQ_ISSUER_AWARE_MARKER) is True


@pytest.mark.parametrize("policy", ["auto", "pq-required"])
def test_the_helper_refuses_an_inline_key_for_an_enrolled_signer(b: Bundle, policy: str) -> None:
    resolver = pq_issuer_key_resolver({did: [multikey_of(s)] for did, s in b.pq.items()})
    p, d, votes = attacked(b)
    s = store()
    kw: dict[str, Any] = {
        "pq_policy": policy,
        "pq_key_resolver": resolver,
        "pq_trust_inline_pub": True,
        "pq_binding_store": s,
        "pq_pin_new": True,
    }
    r = preflight(p, d, votes, b.policy, b.request, at=datetime.now(UTC), **kw)
    assert not r.ok and (r.pq_reason, r.pq_verified) == ("kid-mismatch", False)
    assert s.get(b.agent.did) is None
    p, d, votes, policy_, req = b.parts()
    r = preflight(p, d, votes, policy_, req, at=b.now, **kw)
    assert r.ok and (r.pq_key_source, r.pq_verified) == ("resolver", True)
    assert s.get(b.agent.did) is not None


def test_the_helper_leaves_trust_on_first_use_to_unlisted_signers(b: Bundle) -> None:
    reviewers = pq_issuer_key_resolver(
        {i.did: [multikey_of(b.pq[i.did])] for i in (b.owner, b.second)}
    )
    p, d, votes, policy, req = b.parts()
    r = preflight(
        p, d, votes, policy, req, at=b.now,
        pq_policy="pq-required", pq_key_resolver=reviewers, pq_trust_inline_pub=True,
    )  # fmt: skip
    assert r.ok and (r.pq_status, r.pq_key_source) == ("verified", "inline")
    assert r.pq_verified is None  # an inline-only key is never "verified by a trusted key"
    assert "not a trusted key" in status_line(r)


def test_a_caller_marked_resolver_is_honoured(b: Bundle) -> None:
    def mine(signer_did: str, alg: str, kid: str) -> bytes | None:
        signer = b.pq.get(signer_did)
        return None if signer is None else signer.public_key_bytes()

    setattr(mine, PQ_ISSUER_AWARE_MARKER, True)
    p, d, votes = attacked(b)
    r = preflight(
        p, d, votes, b.policy, b.request, at=datetime.now(UTC),
        pq_key_resolver=mine, pq_trust_inline_pub=True,
    )  # fmt: skip
    assert not r.ok and r.pq_reason == "kid-mismatch"


def test_panel_with_the_helper_and_trust_on_first_use() -> None:
    require_pq()
    panel = Panel()
    approval = panel.approval([(R2, True)])
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=1,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=pq_issuer_key_resolver({R2.did: [multikey_of(panel.pq[R2.did])]}),
        pq_trust_inline_pub=True,
    )
    # R1's gesture receipt counts on first use; R2's witness key is enrolled.
    assert q.ok and [c.key_source for c in q.pq_checks] == ["inline", "resolver"]
    assert R1.did not in {c.signer for c in q.pq_checks[1:]}
