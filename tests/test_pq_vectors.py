"""The stored post-quantum vectors (conformance/pq/), checked as stored: by this
code under every policy, and by the frozen 0.3.0 verifier, which has never heard
of the container.

Since 0.4.0 the vectors are records sm-arp 0.8 and later accept: the proposal
carries ``action_type_label`` and a witness's post-quantum co-signature travels
next to the gesture. The 0.3.0 verifier, run on that sm-arp, no longer accepts
them: it reads the proposal's payload without the label, and it checks the
approval's grant without naming the approver as a trusted issuer. Its quorum
check, which never looked inside the container, still counts the witnesses."""

from __future__ import annotations

import copy
from datetime import datetime
from typing import Any

import pytest
from frozen_v0_3_0 import exact as old_exact
from frozen_v0_3_0 import quorum as old_quorum
from frozen_v0_3_0 import verify as old_verify
from pq_support import flip_sig, load_vector, require_pq, vector_policy, vector_resolver
from sm_arp import verify_receipt

from sm_oversight import verify_quorum
from sm_oversight.exact import inspect_outcome, preflight
from sm_oversight.pq import COSIGNATURE_MEMBER, PQ_EXTENSION_KEY
from sm_oversight.verify import inspect_legacy


@pytest.fixture
def booking() -> dict[str, Any]:
    return load_vector("booking-hybrid.json")


@pytest.fixture
def legacy() -> dict[str, Any]:
    return load_vector("legacy-hybrid.json")


def _at(v: dict[str, Any]) -> datetime:
    return datetime.fromisoformat(v["at"])


def _bundle(v: dict[str, Any]) -> tuple[Any, ...]:
    return v["proposal"], v["decision"], v["votes"], vector_policy(v), v["request"]


# ── the old verifier (runs without the extra) ───────────────────────────────


def test_every_stored_record_is_a_valid_arp_receipt(
    booking: dict[str, Any], legacy: dict[str, Any]
) -> None:
    for role in ("proposal", "decision", "outcome"):
        assert verify_receipt(booking[role]).ok  # sm-arp's strict verifier
    for role in ("approval", "action"):
        assert verify_receipt(legacy[role]).ok
    entries = legacy["approval"]["evidence"]["witness_signatures"]
    assert all(set(entry) == {"witness_did", "signature"} for entry in entries)
    # Two witnesses co-signed with ML-DSA; their containers are carried beside it.
    assert list(legacy["witness_pq"]) == [entry["witness_did"] for entry in entries[:2]]


def test_old_verifier_refuses_the_labelled_booking(booking: dict[str, Any]) -> None:
    old_policy = old_exact.Policy(**vars(vector_policy(booking)))
    p, d, votes, _, req = _bundle(booking)
    r = old_exact.preflight(p, d, votes, old_policy, req, at=_at(booking))
    assert not r.ok and r.stage == "intent"
    stripped = copy.deepcopy(booking)
    del stripped["proposal"]["extensions"]
    p, d, votes, _, req = _bundle(stripped)
    r = old_exact.preflight(p, d, votes, old_policy, req, at=_at(booking))
    assert not r.ok and r.stage == "receipt"  # the Ed25519 signature covers the container


def test_old_verifier_on_the_legacy_record(legacy: dict[str, Any]) -> None:
    trusted = set(legacy["trusted"])
    res = old_verify.inspect_legacy(
        legacy["action"], legacy["approval"], required_m=legacy["m"], trusted_reviewers=trusted
    )
    assert not res.ok and res.stage == "authority"
    assert old_quorum.verify_quorum(legacy["approval"], m=3, trusted=trusted).ok


# ── this code, under each policy ─────────────────────────────────────────────


def test_booking_vector_under_every_policy(booking: dict[str, Any]) -> None:
    require_pq()
    resolver = vector_resolver(booking)
    at = _at(booking)
    r = preflight(*_bundle(booking), at=at, pq_policy="pq-required", pq_key_resolver=resolver)
    assert r.ok and r.pq_status == "verified" and r.pq_key_source == "resolver"
    r = inspect_outcome(
        booking["outcome"],
        *_bundle(booking),
        reserved_at=at,
        pq_policy="pq-required",
        pq_key_resolver=resolver,
    )
    assert r.ok and r.stage == "succeeded" and len(r.pq_checks) == 5
    r = preflight(*_bundle(booking), at=at)
    assert r.ok and r.pq_status == "not-checked"  # votes need a resolver
    r = preflight(*_bundle(booking), at=at, pq_policy="classical")
    assert r.ok and r.pq_reason == "policy-classical"
    r = preflight(*_bundle(booking), at=at, pq_policy="pq-required")
    assert not r.ok and r.stage == "pq_signature"


def test_booking_vector_negatives(booking: dict[str, Any]) -> None:
    require_pq()
    resolver = vector_resolver(booking)
    at = _at(booking)
    tampered = copy.deepcopy(booking)
    flip_sig(tampered["votes"][0][COSIGNATURE_MEMBER]["signatures"][0])
    r = preflight(*_bundle(tampered), at=at, pq_key_resolver=resolver)
    assert not r.ok and r.pq_reason == "bad-signature"
    stripped = copy.deepcopy(booking)
    del stripped["votes"][1][COSIGNATURE_MEMBER]
    r = preflight(*_bundle(stripped), at=at, pq_policy="pq-required", pq_key_resolver=resolver)
    assert not r.ok and r.stage == "pq_signature" and r.pq_reason == "no-container"
    swapped = copy.deepcopy(booking)
    swapped["votes"][0][COSIGNATURE_MEMBER], swapped["votes"][1][COSIGNATURE_MEMBER] = (
        swapped["votes"][1][COSIGNATURE_MEMBER],
        swapped["votes"][0][COSIGNATURE_MEMBER],
    )
    r = preflight(*_bundle(swapped), at=at, pq_key_resolver=resolver)
    assert not r.ok and r.stage == "pq_signature"
    unknown = copy.deepcopy(booking)
    unknown["proposal"]["extensions"][PQ_EXTENSION_KEY]["signatures"][0]["alg"] = "ml-dsa-99"
    r = preflight(*_bundle(unknown), at=at, pq_key_resolver=resolver)
    assert not r.ok  # Ed25519 covers the container: rejected before any key is used


def test_legacy_vector_under_every_policy(legacy: dict[str, Any]) -> None:
    require_pq()
    resolver = vector_resolver(legacy)
    trusted = set(legacy["trusted"])
    res = inspect_legacy(
        legacy["action"],
        legacy["approval"],
        required_m=2,
        trusted_reviewers=trusted,
        witness_pq=legacy["witness_pq"],
        pq_policy="pq-required",
        pq_key_resolver=resolver,
    )
    assert res.ok and res.pq_status == "verified"
    q = verify_quorum(
        legacy["approval"],
        m=3,
        trusted=trusted,
        witness_pq=legacy["witness_pq"],
        pq_policy="pq-required",
        pq_key_resolver=resolver,
    )
    assert not q.ok and q.valid_count == 2 and q.pq_rejected_witnesses == 1
    q = verify_quorum(
        legacy["approval"],
        m=3,
        trusted=trusted,
        witness_pq=legacy["witness_pq"],
        pq_key_resolver=resolver,
    )
    assert q.ok and q.pq_reason == "no-container"


def test_existing_plain_vector_under_the_new_code() -> None:
    plain = load_vector("../booking.json")
    args = (
        plain["proposal"],
        plain["decision"],
        plain["votes"],
        vector_policy(plain),
        plain["request"],
    )
    at = datetime.fromisoformat(plain["at"])
    r = preflight(*args, at=at)
    assert r.ok and r.pq_status == "not-checked" and r.pq_reason == "no-container"
    assert not r.pq_present
    r = preflight(*args, at=at, pq_policy="pq-required")
    assert not r.ok and r.stage == "pq_signature"
