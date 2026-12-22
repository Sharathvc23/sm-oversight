"""Post-quantum verification on the 0.1 inspection path: verify_quorum and
inspect_legacy. The gesture, the executed action and every witness get the same
policy; a witness the policy rejects is not counted; pins are written last.

A witness's post-quantum co-signature travels next to the gesture, in
``witness_pq``; gestures written by 0.4, with it inside the witness entry, are
still read."""

from __future__ import annotations

import copy
from typing import Any

import pytest
from pq_support import container, ed25519, flip_sig, ml_dsa, require_pq, resign, resolver_for
from sm_arp import build_action, issue_receipt

from sm_oversight import add_witness, build_oversight_approval, verify_quorum
from sm_oversight.pq import COSIGNATURE_MEMBER, hybridize_receipt
from sm_oversight.quorum import detach_witness_pq
from sm_oversight.verify import inspect_legacy

PRINCIPAL, AGENT = ed25519("principal"), ed25519("agent")
R1, R2, R3 = ed25519("r1"), ed25519("r2"), ed25519("r3")
TRUSTED = {R1.did, R2.did, R3.did}


class Panel:
    def __init__(self) -> None:
        self.pq = {
            i.did: ml_dsa(n) for i, n in ((AGENT, "agent"), (R1, "r1"), (R2, "r2"), (R3, "r3"))
        }
        self.resolver = resolver_for(self.pq)
        self.carried: dict[str, dict[str, Any]] = {}

    def wpq(self, approval: dict[str, Any]) -> dict[str, Any]:
        """The witness_pq written next to ``approval``."""
        return self.carried.setdefault(approval["receipt_id"], {})

    def approval(self, witnesses: list[Any], *, hybrid: bool = True) -> dict[str, Any]:
        approval = build_oversight_approval(
            R1,
            principal_did=PRINCIPAL.did,
            agent_did=AGENT.did,
            reviews_receipt_id="00000000-0000-4000-8000-000000000001",
            action_category="purchase",
            grant_expires_at="2099-01-01T00:00:00Z",
            pq_signer=self.pq[R1.did] if hybrid else None,
        )
        for w, pq in witnesses:
            add_witness(
                approval,
                w,
                pq_signer=self.pq[w.did] if pq else None,
                witness_pq=self.wpq(approval),
            )
        return approval

    def executed(self, approval: dict[str, Any], *, hybrid: bool = True) -> dict[str, Any]:
        action = build_action(
            category="purchase",
            human_summary="execute buy",
            granted_by_receipt_id=approval["receipt_id"],
        )
        receipt = issue_receipt(AGENT, principal_did=PRINCIPAL.did, action=action)
        return hybridize_receipt(AGENT, receipt, self.pq[AGENT.did]) if hybrid else receipt


@pytest.fixture
def panel() -> Panel:
    require_pq()
    return Panel()


def store() -> Any:
    from sm_signing import InMemoryBindingStore

    return InMemoryBindingStore()


# ── quorum ───────────────────────────────────────────────────────────────────


def test_hybrid_quorum_verifies(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    for policy in ("auto", "pq-required"):
        q = verify_quorum(
            approval,
            witness_pq=panel.wpq(approval),
            m=2,
            trusted=TRUSTED,
            pq_policy=policy,
            pq_key_resolver=panel.resolver,
        )
        assert q.ok and q.valid_count == 2 and q.pq_status == "verified"
        assert [c.role for c in q.pq_checks] == ["gesture", "witness", "witness"]


def test_classical_witness_counts_under_auto_not_under_pq_required(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True), (R3, False)])
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=3,
        trusted=TRUSTED,
        pq_key_resolver=panel.resolver,
    )
    assert q.ok and q.valid_count == 3
    assert q.pq_status == "not-checked" and q.pq_reason == "no-container"
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=3,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
    )
    assert not q.ok and q.stage == "quorum" and q.valid_count == 2
    assert q.pq_rejected_witnesses == 1 and "post-quantum" in q.detail
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
    )
    assert q.ok and q.pq_status == "verified"


def test_tampered_witness_pq_signature_is_not_counted(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    flip_sig(panel.wpq(approval)[R2.did]["signatures"][0])
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_key_resolver=panel.resolver,
    )
    assert not q.ok and q.valid_count == 1 and q.pq_rejected_witnesses == 1


def test_witness_sidecar_signed_with_another_reviewers_key(panel: Panel) -> None:
    approval = panel.approval([(R1, True)])
    # R2's witness, R1's ML-DSA key
    add_witness(approval, R2, pq_signer=panel.pq[R1.did], witness_pq=panel.wpq(approval))
    for policy in ("auto", "pq-required"):
        q = verify_quorum(
            approval,
            witness_pq=panel.wpq(approval),
            m=2,
            trusted=TRUSTED,
            pq_policy=policy,
            pq_key_resolver=panel.resolver,
        )
        assert not q.ok and q.valid_count == 1


def test_witness_inline_pub_is_not_trusted(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    q = verify_quorum(
        approval, witness_pq=panel.wpq(approval), m=2, trusted=TRUSTED
    )  # auto, no resolver
    assert q.ok and q.pq_status == "not-checked"
    assert [c.reason for c in q.pq_checks][1:] == ["key-untrusted", "key-untrusted"]
    r1_key = panel.pq[R1.did].public_key_bytes()
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=lambda s, a, k: r1_key if s == R1.did else None,
    )
    assert not q.ok and q.valid_count == 1 and q.pq_rejected_witnesses == 1
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
        pq_trust_inline_pub=True,
    )
    assert q.ok


def test_gesture_pq_failure_rejects_before_witnesses(panel: Panel) -> None:
    approval = panel.approval([])
    flip_sig(container(approval)["signatures"][0])
    approval = resign(R1, approval)
    add_witness(approval, R1, pq_signer=panel.pq[R1.did], witness_pq=panel.wpq(approval))
    add_witness(approval, R2, pq_signer=panel.pq[R2.did], witness_pq=panel.wpq(approval))
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_key_resolver=panel.resolver,
    )
    assert not q.ok and q.stage == "pq_signature" and q.valid_count == 0


def test_witness_signature_cannot_move_to_a_vote_role(panel: Panel) -> None:
    """A witness sidecar names its role; copied onto a vote it does not verify."""
    from pq_support import Bundle

    from sm_oversight.exact import preflight

    b = Bundle()
    approval = panel.approval([(R1, True)])
    votes = copy.deepcopy(b.votes)
    votes[0][COSIGNATURE_MEMBER] = panel.wpq(approval)[R1.did]
    r = preflight(*b.parts()[:2], votes, b.policy, b.request, at=b.now, pq_key_resolver=b.resolver)
    assert not r.ok and r.stage == "pq_signature"


# ── inspect_legacy ───────────────────────────────────────────────────────────


def test_legacy_inspection_with_post_quantum_signatures(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    action = panel.executed(approval)
    res = inspect_legacy(
        action,
        approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        witness_pq=panel.wpq(approval),
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
    )
    assert res.ok and res.stage == "legacy" and res.pq_status == "verified"
    assert [c.role for c in res.pq_checks] == ["gesture", "action", "witness", "witness"]


def test_legacy_inspection_policy_reaches_action_and_grant(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    plain_action = panel.executed(approval, hybrid=False)
    res = inspect_legacy(
        plain_action,
        approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        witness_pq=panel.wpq(approval),
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
    )
    assert not res.ok and res.stage == "pq_signature" and "executed action" in res.detail
    plain_approval = panel.approval([(R1, True), (R2, True)], hybrid=False)
    res = inspect_legacy(
        panel.executed(plain_approval),
        plain_approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        witness_pq=panel.wpq(plain_approval),
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
    )
    assert not res.ok and res.stage == "pq_signature" and "approval" in res.detail
    res = inspect_legacy(
        panel.executed(plain_approval, hybrid=False),
        plain_approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        witness_pq=panel.wpq(plain_approval),
    )
    assert res.ok and res.pq_status == "not-checked" and res.pq_reason == "no-container"


def test_legacy_inspection_rejects_a_key_of_another_issuer(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    action = build_action(
        category="purchase", human_summary="x", granted_by_receipt_id=approval["receipt_id"]
    )
    receipt = issue_receipt(AGENT, principal_did=PRINCIPAL.did, action=action)
    forged = hybridize_receipt(AGENT, receipt, panel.pq[R2.did])  # agent's action, R2's key
    for policy in ("auto", "pq-required"):
        res = inspect_legacy(
            forged,
            approval,
            required_m=2,
            trusted_reviewers=TRUSTED,
            witness_pq=panel.wpq(approval),
            pq_policy=policy,
            pq_key_resolver=panel.resolver,
        )
        assert not res.ok and res.stage == "pq_signature"


def test_pins_only_after_the_last_stage(panel: Panel) -> None:
    s = store()
    approval = panel.approval([(R1, True), (R2, True)])
    out_of_scope = build_action(
        category="payment_sent", human_summary="x", granted_by_receipt_id=approval["receipt_id"]
    )
    action = hybridize_receipt(
        AGENT,
        issue_receipt(AGENT, principal_did=PRINCIPAL.did, action=out_of_scope),
        panel.pq[AGENT.did],
    )
    res = inspect_legacy(
        action,
        approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        witness_pq=panel.wpq(approval),
        pq_key_resolver=panel.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    assert not res.ok and res.stage == "authority"
    assert all(s.get(i.did) is None for i in (AGENT, R1, R2))
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=3,
        trusted=TRUSTED,
        pq_key_resolver=panel.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    assert not q.ok and all(s.get(i.did) is None for i in (R1, R2))
    res = inspect_legacy(
        panel.executed(approval),
        approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        witness_pq=panel.wpq(approval),
        pq_key_resolver=panel.resolver,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    assert res.ok and all(s.get(i.did) is not None for i in (AGENT, R1, R2))


def test_inline_keys_are_pinned_only_on_explicit_trust(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    s = store()
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_binding_store=s,
        pq_pin_new=True,
    )
    # Accepted on Ed25519, but no key named only by a record's own `pub` is pinned.
    assert q.ok and s.get(R1.did) is None and s.get(R2.did) is None
    q = verify_quorum(
        approval,
        witness_pq=panel.wpq(approval),
        m=2,
        trusted=TRUSTED,
        pq_binding_store=s,
        pq_pin_new=True,
        pq_trust_inline_pub=True,
    )
    # Trust on first use: the gesture's key, which its Ed25519 signature covers, is
    # pinned. R2's witness key is named only by its own sidecar and never is.
    assert q.ok and s.get(R1.did) is not None and s.get(R2.did) is None


# ── hostile records never raise ──────────────────────────────────────────────


@pytest.mark.parametrize(
    "mutate",
    [
        lambda a: a.__setitem__("evidence", []),
        lambda a: a.__setitem__("evidence", {"witness_signatures": 5}),
        lambda a: a["action"].__setitem__("machine_payload", []),
        lambda a: a.__setitem__("issuer_did", "did:key:z" + "1" * 50_000),
        lambda a: a.__setitem__("issuer_did", ["x"]),
    ],
)
def test_hostile_gesture_is_rejected_not_raised(mutate: Any) -> None:
    approval = build_oversight_approval(
        R1,
        principal_did=PRINCIPAL.did,
        agent_did=AGENT.did,
        reviews_receipt_id="x",
        action_category="purchase",
        grant_expires_at="2099-01-01T00:00:00Z",
    )
    add_witness(approval, R1)
    mutate(approval)
    assert not verify_quorum(approval, m=1, trusted=TRUSTED).ok
    executed = issue_receipt(
        AGENT,
        principal_did=PRINCIPAL.did,
        action=build_action(
            category="purchase",
            human_summary="x",
            granted_by_receipt_id="00000000-0000-4000-8000-0000000000ff",
        ),
    )
    assert not inspect_legacy(executed, approval, required_m=1, trusted_reviewers=TRUSTED).ok
    assert not inspect_legacy(approval, 42, required_m=1, trusted_reviewers=TRUSTED).ok  # type: ignore[arg-type]


# ── the carrier: witness_pq next to the gesture; 0.4 entries still read ──────


def test_witness_entries_are_the_arp_witness_entry(panel: Panel) -> None:
    from sm_arp import verify_receipt

    approval = panel.approval([(R1, True), (R2, True), (R3, False)])
    entries = approval["evidence"]["witness_signatures"]
    assert [sorted(e) for e in entries] == [["signature", "witness_did"]] * 3
    assert sorted(panel.wpq(approval)) == sorted([R1.did, R2.did])
    assert verify_receipt(approval).ok  # sm-arp's strict schema accepts the gesture


def test_add_witness_with_pq_signer_needs_witness_pq(panel: Panel) -> None:
    approval = panel.approval([])
    with pytest.raises(ValueError, match="witness_pq"):
        add_witness(approval, R1, pq_signer=panel.pq[R1.did])
    assert "witness_signatures" not in approval.get("evidence", {})


def _as_written_by_0_4(approval: dict[str, Any], wpq: dict[str, Any]) -> dict[str, Any]:
    """The gesture as sm-oversight 0.4 wrote it: each container inside its entry."""
    old = copy.deepcopy(approval)
    for entry in old["evidence"]["witness_signatures"]:
        if entry["witness_did"] in wpq:
            entry[COSIGNATURE_MEMBER] = copy.deepcopy(wpq[entry["witness_did"]])
    return old


def test_gestures_written_by_0_4_are_still_read(panel: Panel) -> None:
    from sm_arp import verify_receipt

    approval = panel.approval([(R1, True), (R2, True)])
    old = _as_written_by_0_4(approval, panel.wpq(approval))
    before = copy.deepcopy(old)
    assert not verify_receipt(old).ok  # sm-arp rejects the member inside the entry
    clean, carried = detach_witness_pq(old)
    assert clean == approval and carried == panel.wpq(approval) and old == before
    q = verify_quorum(
        old, m=2, trusted=TRUSTED, pq_policy="pq-required", pq_key_resolver=panel.resolver
    )
    assert q.ok and q.pq_status == "verified" and q.valid_count == 2
    res = inspect_legacy(
        panel.executed(approval),
        old,
        required_m=2,
        trusted_reviewers=TRUSTED,
        pq_policy="pq-required",
        pq_key_resolver=panel.resolver,
    )
    assert res.ok and res.stage == "legacy" and res.pq_status == "verified"


def test_witness_pq_next_to_the_gesture_wins_over_the_entry(panel: Panel) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    wpq = panel.wpq(approval)
    bad = copy.deepcopy(wpq)
    flip_sig(bad[R2.did]["signatures"][0])
    kw: dict[str, Any] = {
        "m": 2,
        "trusted": TRUSTED,
        "pq_policy": "pq-required",
        "pq_key_resolver": panel.resolver,
    }
    assert verify_quorum(_as_written_by_0_4(approval, bad), witness_pq=wpq, **kw).ok
    q = verify_quorum(_as_written_by_0_4(approval, wpq), witness_pq=bad, **kw)
    assert not q.ok and q.valid_count == 1 and q.pq_rejected_witnesses == 1


@pytest.mark.parametrize("witness_pq", [5, ["x"], "did:key:z6Mk", {R1.did: 5}, {7: {}}])
def test_hostile_witness_pq_is_rejected_not_raised(panel: Panel, witness_pq: Any) -> None:
    approval = panel.approval([(R1, True), (R2, True)])
    kw: dict[str, Any] = {"pq_policy": "pq-required", "pq_key_resolver": panel.resolver}
    assert not verify_quorum(approval, m=2, trusted=TRUSTED, witness_pq=witness_pq, **kw).ok
    res = inspect_legacy(
        panel.executed(approval),
        approval,
        required_m=2,
        trusted_reviewers=TRUSTED,
        witness_pq=witness_pq,
        **kw,
    )
    assert not res.ok
