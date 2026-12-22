"""Issuing: without ``pq_signer`` every record is byte-for-byte what 0.3.0 produced;
with it, the container sits at the documented carrier and signing is nested."""

from __future__ import annotations

import base64
import copy
import hashlib
import json
from typing import Any

import pytest
from frozen_v0_3_0 import exact as old_exact
from frozen_v0_3_0 import quorum as old_quorum
from pq_support import REPO, Bundle, container, ed25519, ml_dsa, require_pq
from sm_arp import build_action, canonical_bytes, issue_receipt, verify_receipt

import sm_oversight
from sm_oversight import add_witness, build_oversight_approval, build_oversight_decision
from sm_oversight.exact import PROPOSAL_LABEL, decide, propose, record_outcome, vote
from sm_oversight.pq import (
    COSIGNATURE_MEMBER,
    PQ_EXTENSION_KEY,
    cosignature_signing_bytes,
    receipt_pq_signing_input,
)

# ── default output is unchanged (runs without the extra) ─────────────────────


@pytest.fixture
def fixed_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    import sm_arp.receipts as receipts

    monkeypatch.setattr(receipts, "new_receipt_id", lambda: "1d2e3f40-5a6b-4c7d-8e9f-0a1b2c3d4e5f")
    monkeypatch.setattr(receipts, "now_iso", lambda: "2026-12-06T10:00:00Z")


def _bytes(value: Any) -> bytes:
    return json.dumps(value, separators=(",", ":")).encode()


def test_exact_records_byte_identical_to_0_3_0(fixed_clock: None) -> None:
    bundle = Bundle(hybrid=False)
    policy, agent, owner = bundle.policy, bundle.agent, bundle.owner
    old_policy = old_exact.Policy(**vars(policy))
    new_p = propose(agent, policy, bundle.request, summary="Book")
    # The proposal differs from 0.3.0's by one member: ARP category "other" requires
    # machine_payload.action_type_label, and sm-arp 0.8 and later refuse to issue
    # 0.3.0's proposal without it. Signed with that member added, the 0.3.0
    # proposal is byte for byte the new one.
    with pytest.raises(ValueError, match="action_type_label"):
        old_exact.propose(agent, old_policy, bundle.request, summary="Book")
    payload = {
        "version": old_exact.VERSION,
        "policy": old_policy.digest(),
        "request": bundle.request,
    }
    assert new_p["action"]["machine_payload"] == {**payload, "action_type_label": PROPOSAL_LABEL}
    labelled = issue_receipt(
        agent,
        principal_did=policy.principal,
        action=build_action(
            category="other",
            outcome="pending",
            human_summary="Book",
            machine_payload={"action_type_label": PROPOSAL_LABEL, **payload},
        ),
    )
    assert _bytes(new_p) == _bytes(labelled)
    # Every other record is 0.3.0's, given the same proposal.
    old_p = new_p
    new_d = decide(owner, new_p, policy, decision="approve", expires="2026-12-06T10:05:00+00:00")
    old_d = old_exact.decide(
        owner, old_p, old_policy, decision="approve", expires="2026-12-06T10:05:00+00:00"
    )
    assert _bytes(new_d) == _bytes(old_d)
    assert _bytes(vote(owner, new_d)) == _bytes(old_exact.vote(owner, old_d))
    assert set(vote(owner, new_d)) == {"signer", "signature"}
    new_o = record_outcome(
        bundle.executor, policy, new_p, new_d, bundle.request, state="failed", provider_ref="r"
    )
    old_o = old_exact.record_outcome(
        bundle.executor, old_policy, old_p, old_d, bundle.request, state="failed", provider_ref="r"
    )
    assert _bytes(new_o) == _bytes(old_o)
    assert "extensions" not in new_p and "extensions" not in new_d and "extensions" not in new_o


def test_gestures_and_witnesses_byte_identical_to_0_3_0(fixed_clock: None) -> None:
    r1, r2, agent = ed25519("r1"), ed25519("r2"), ed25519("agent")
    kwargs: dict[str, Any] = {
        "principal_did": r1.did,
        "agent_did": agent.did,
        "reviews_receipt_id": "x",
        "action_category": "purchase",
        "grant_expires_at": "2099-01-01T00:00:00Z",
    }
    approval = build_oversight_approval(r1, **kwargs)
    # 0.3.0 built the gesture with exactly this sm_arp call.
    expected = issue_receipt(
        r1,
        principal_did=r1.did,
        action=build_action(
            category="authority_granted",
            human_summary=f"Approved purchase for {agent.did[:24]}…",
            machine_payload={
                "granted_scope": ["purchase"],
                "granted_to_did": agent.did,
                "grant_expires_at": "2099-01-01T00:00:00Z",
                "oversight": {
                    "decision": "approved",
                    "reviews_receipt_id": "x",
                    "reviewers": [r1.did],
                },
            },
        ),
    )
    assert _bytes(approval) == _bytes(expected)
    old = copy.deepcopy(approval)
    add_witness(approval, r2)
    old_quorum.add_witness(old, r2)
    assert _bytes(approval) == _bytes(old)
    assert set(approval["evidence"]["witness_signatures"][0]) == {"witness_did", "signature"}
    denial = build_oversight_decision(
        r1, decision="denied", principal_did=r1.did, reviews_receipt_id="x"
    )
    assert "extensions" not in denial


def test_the_0_2_vector_is_kept_as_written() -> None:
    """conformance/booking-0.2.json is the 0.2 vector, kept byte for byte as a
    record of what 0.2 to 0.4 signed. Its proposal has no ``action_type_label``,
    so it is not a valid receipt under sm-arp 0.8 and later and is refused."""
    from datetime import datetime

    from pq_support import load_vector, vector_policy

    from sm_oversight.exact import preflight

    data = (REPO / "conformance" / "booking-0.2.json").read_bytes()
    assert hashlib.sha256(data).hexdigest() == (
        "e5bad768ca7c9ea2c29c1d7ef45c7c5b32527f7546a030886fdd0fbf4f59fbe4"
    )
    v = load_vector("../booking-0.2.json")
    args = (v["proposal"], v["decision"], v["votes"], vector_policy(v), v["request"])
    r = preflight(*args, at=datetime.fromisoformat(v["at"]))
    assert not r.ok and r.stage == "receipt"


def test_version_bumped() -> None:
    assert sm_oversight.__version__ == "0.4.0"


# ── hybrid issuance (needs the extra) ─────────────────────────────────────────


@pytest.fixture
def pq() -> None:
    require_pq()


def test_receipt_container_is_at_the_extension_point(pq: None) -> None:
    b = Bundle()
    for receipt in (b.proposal, b.decision):
        c = container(receipt)
        assert c["v"] == 1 and len(c["signatures"]) == 1
        entry = c["signatures"][0]
        assert entry["alg"] == "ml-dsa-65" and entry["kid"].startswith("sha256:")
        assert set(entry) == {"alg", "kid", "sig", "pub"}
        assert verify_receipt(receipt).ok  # strict ARP verifier: still a valid receipt
        assert set(receipt["extensions"]) == {PQ_EXTENSION_KEY}


def test_nested_signing_classical_covers_the_container(pq: None) -> None:
    b = Bundle()
    stripped = copy.deepcopy(b.proposal)
    del stripped["extensions"]
    assert not verify_receipt(stripped).ok
    altered = copy.deepcopy(b.proposal)
    container(altered)["signatures"][0]["sig"] = container(b.decision)["signatures"][0]["sig"]
    assert not verify_receipt(altered).ok


def test_pq_signing_input_is_profile_prefix_plus_canonical_bytes_without_sigs(pq: None) -> None:
    b = Bundle()
    body = copy.deepcopy(b.proposal)
    for entry in container(body)["signatures"]:
        del entry["sig"]
    expected = b"sm-signing/hybrid/v1\x00" + canonical_bytes(body, include_signature=False)
    assert receipt_pq_signing_input(b.proposal) == expected
    signer = b.pq[b.agent.did]
    from sm_signing import SigAlg, verifier_for

    sig = base64.b64decode(container(b.proposal)["signatures"][0]["sig"])
    assert verifier_for(SigAlg.ML_DSA_65, signer.public_key_multibase()).verify(expected, sig)


def test_include_pq_pub_false_omits_the_key(pq: None) -> None:
    owner, agent = ed25519("owner"), ed25519("agent")
    approval = build_oversight_approval(
        owner,
        principal_did=owner.did,
        agent_did=agent.did,
        reviews_receipt_id="x",
        action_category="purchase",
        grant_expires_at="2099-01-01T00:00:00Z",
        pq_signer=ml_dsa("owner"),
        include_pq_pub=False,
    )
    assert set(container(approval)["signatures"][0]) == {"alg", "kid", "sig"}
    with pytest.raises(TypeError):
        build_oversight_decision(
            owner,
            decision="denied",
            principal_did=owner.did,
            reviews_receipt_id="x",
            pq_signer=ml_dsa("owner"),
            include_pq_pub="no",  # type: ignore[arg-type]
        )


def test_vote_and_witness_carry_a_sidecar_container(pq: None) -> None:
    b = Bundle()
    entry = b.votes[0]
    assert set(entry) == {"signer", "signature", COSIGNATURE_MEMBER}
    # The Ed25519 vote signature is exactly the 0.3.0 one: the sidecar is outside it.
    assert entry["signature"] == old_exact.vote(b.owner, b.decision)["signature"]
    r1, r2 = ed25519("r1"), ed25519("r2")
    approval = build_oversight_approval(
        r1,
        principal_did=r1.did,
        agent_did=r2.did,
        reviews_receipt_id="x",
        action_category="purchase",
        grant_expires_at="2099-01-01T00:00:00Z",
    )
    witness_pq: dict[str, Any] = {}
    add_witness(approval, r2, pq_signer=ml_dsa("r2"), witness_pq=witness_pq)
    (witness,) = approval["evidence"]["witness_signatures"]
    # The entry is ARP's witness entry; the post-quantum part is carried beside it.
    assert set(witness) == {"witness_did", "signature"}
    assert list(witness_pq) == [r2.did] and witness_pq[r2.did]["v"] == 1
    # Witnessing (with or without a post-quantum part) never touches the receipt.
    assert verify_receipt(approval).ok


def test_cosignature_input_binds_role_signer_and_message() -> None:
    c = {"v": 1, "signatures": [{"alg": "ml-dsa-65", "kid": "sha256:" + "0" * 64}]}
    base = cosignature_signing_bytes("vote", "did:key:zA", b"m", c)
    assert base.startswith(b"sm-oversight/hybrid-cosignature/v1\x00")
    assert base != cosignature_signing_bytes("witness", "did:key:zA", b"m", c)
    assert base != cosignature_signing_bytes("vote", "did:key:zB", b"m", c)
    assert base != cosignature_signing_bytes("vote", "did:key:zA", b"n", c)


def test_two_post_quantum_signers(pq: None) -> None:
    owner, agent = ed25519("owner"), ed25519("agent")
    approval = build_oversight_approval(
        owner,
        principal_did=owner.did,
        agent_did=agent.did,
        reviews_receipt_id="x",
        action_category="purchase",
        grant_expires_at="2099-01-01T00:00:00Z",
        pq_signer=[ml_dsa("owner"), ml_dsa("owner-87", "ml-dsa-87")],
    )
    assert [e["alg"] for e in container(approval)["signatures"]] == ["ml-dsa-65", "ml-dsa-87"]
    assert verify_receipt(approval).ok
