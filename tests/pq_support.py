"""Support for the post-quantum tests.

Tests that issue or check ML-DSA signatures need the ``pq`` extra
(``pip install -e '.[pq]'``). Where it is missing they skip. A skip must never be
how CI goes green, so CI sets ``SM_OVERSIGHT_REQUIRE_PQ=1``, and then a missing or
unusable extra fails the test instead (:func:`require_pq`).

Nothing here imports the extra at import time, so every test module can be
collected without it.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import os
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import pytest
from sm_arp import Identity, canonical_bytes

from sm_oversight.exact import Policy, decide, propose, vote
from sm_oversight.pq import PQ_EXTENSION_KEY, pq_available

REQUIRE_PQ_ENV = "SM_OVERSIGHT_REQUIRE_PQ"
REPO = Path(__file__).resolve().parents[1]
VECTORS = REPO / "conformance" / "pq"


def pq_problem() -> Exception | None:
    """``None`` when ML-DSA can be used here, else why not."""
    if not pq_available():
        return RuntimeError("the 'pq' extra (sm-signing>=0.3.1) is not installed")
    try:
        from sm_signing import SigAlg, load_signer

        load_signer(SigAlg.ML_DSA_65, bytes(32)).sign(b"probe")
    except Exception as exc:  # the backend itself is unusable
        return exc
    return None


def require_pq() -> None:
    """Skip without the ``pq`` extra; fail when ``SM_OVERSIGHT_REQUIRE_PQ=1``."""
    problem = pq_problem()
    if problem is None:
        return
    if os.environ.get(REQUIRE_PQ_ENV) == "1":
        raise RuntimeError(f"{REQUIRE_PQ_ENV}=1 but ML-DSA is not usable: {problem}")
    pytest.skip("needs the 'pq' extra (pip install -e '.[pq]')")


def ed25519(label: str) -> Identity:
    return Identity.from_seed(hashlib.sha256(f"test ed25519 {label}".encode()).digest())


def ml_dsa(label: str, alg: str = "ml-dsa-65") -> Any:
    from sm_signing import SigAlg, load_signer

    return load_signer(SigAlg(alg), hashlib.sha256(f"test ml-dsa {label}".encode()).digest())


def multikey_of(signer: Any) -> str:
    """The signer's ML-DSA public key as a container's ``pub`` member writes it."""
    from sm_signing import multikey_encode

    return str(multikey_encode(signer.alg, signer.public_key_bytes()))


def resolver_for(keys: dict[str, Any]) -> Any:
    """A correct, issuer-aware resolver over ``{did: signer}``: the key of the
    signer asked about, whatever kid is asked. A listed signer never gets ``None``,
    so it carries the issuer-aware marker."""
    from sm_oversight.pq import PQ_ISSUER_AWARE_MARKER

    table = {did: signer.public_key_bytes() for did, signer in keys.items()}

    def resolve(signer_did: str, alg: str, kid: str) -> bytes | None:
        return table.get(signer_did)

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


def load_vector(name: str) -> dict[str, Any]:
    data: dict[str, Any] = json.loads((VECTORS / name).read_text(encoding="utf-8"))
    return data


def vector_resolver(vector: dict[str, Any]) -> Any:
    from sm_signing import multikey_decode

    table = {did: multikey_decode(pub)[1] for did, pub in vector["pq_keys"].items()}
    return lambda signer_did, alg, kid: table.get(signer_did)


def vector_policy(vector: dict[str, Any]) -> Policy:
    return Policy(**{**vector["policy"], "reviewers": tuple(vector["policy"]["reviewers"])})


def resign(identity: Identity, receipt: dict[str, Any]) -> dict[str, Any]:
    """``receipt`` with a fresh Ed25519 signature by ``identity``: what an attacker
    who can forge Ed25519 (or the issuer) can produce after changing the body."""
    body = {k: v for k, v in receipt.items() if k != "signature"}
    body["signature"] = base64.b64encode(
        identity.sign(canonical_bytes(body, include_signature=False))
    ).decode("ascii")
    return body


def container(receipt: dict[str, Any]) -> dict[str, Any]:
    value: dict[str, Any] = receipt["extensions"][PQ_EXTENSION_KEY]
    return value


def flip_sig(entry: dict[str, Any]) -> None:
    """Corrupt one byte of a container entry's ML-DSA signature, in place."""
    raw = bytearray(base64.b64decode(entry["sig"]))
    raw[10] ^= 0x01
    entry["sig"] = base64.b64encode(bytes(raw)).decode("ascii")


class Bundle:
    """An exact-action bundle whose every record carries a post-quantum signature."""

    def __init__(self, *, hybrid: bool = True) -> None:
        self.owner, self.agent, self.executor, self.second = (
            ed25519(x) for x in ("owner", "agent", "executor", "second")
        )
        # A plain bundle needs no ML-DSA at all, so it can be built without the extra.
        self.pq = (
            {
                i.did: ml_dsa(label)
                for i, label in (
                    (self.owner, "owner"),
                    (self.agent, "agent"),
                    (self.executor, "executor"),
                    (self.second, "second"),
                )
            }
            if hybrid
            else {}
        )
        self.resolver = resolver_for(self.pq)
        self.policy = Policy(
            self.owner.did,
            self.agent.did,
            self.executor.did,
            "book/1",
            (self.owner.did, self.second.did),
            2,
            "r1",
        )
        self.request = {"fare": 43200, "currency": "USD", "payee": "carrier:a"}
        start = datetime.now(UTC)
        self.hybrid = hybrid
        self.proposal = propose(
            self.agent, self.policy, self.request, summary="Book", pq_signer=self._pq(self.agent)
        )
        self.decision = decide(
            self.owner,
            self.proposal,
            self.policy,
            decision="approve",
            expires=(start + timedelta(minutes=5)).isoformat(),
            pq_signer=self._pq(self.owner),
        )
        self.votes = [
            vote(key, self.decision, pq_signer=self._pq(key)) for key in (self.owner, self.second)
        ]
        # Taken after issuing: issued_at is whole seconds, and signing can cross a
        # second boundary, so a time taken before issuing can precede issued_at.
        self.now = datetime.now(UTC)

    def _pq(self, identity: Identity) -> Any:
        return self.pq[identity.did] if self.hybrid else None

    def parts(self) -> tuple[Any, ...]:
        return (
            copy.deepcopy(self.proposal),
            copy.deepcopy(self.decision),
            copy.deepcopy(self.votes),
            self.policy,
            dict(self.request),
        )
