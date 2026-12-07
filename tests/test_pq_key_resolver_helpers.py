"""The resolver helpers: ``pq_issuer_key_resolver`` (the suite's map of multibase
keys) and ``issuer_key_resolver`` (one raw key per signer).

ASSUMPTIONS the code under test makes
  * the map is the verifier's own configuration, read once when the resolver is
    built;
  * a resolver marked issuer-aware never answers ``None`` for a signer it lists.

GAPS it must not have
  * a listed signer whose value is ``None`` or an empty list: the resolver would
    answer ``None`` for an enrolled signer, which is exactly what lets trust on
    first use put a key the record carries in place of the enrolled one;
  * a value of the wrong shape (a string, raw bytes in the multibase map, a
    non-ML-DSA key) accepted and then failing every record as ``resolver-error``;
  * a ``PQContext`` built by hand that skips the trust-on-first-use refusal.

WAYS TO GET A WRONG ANSWER WITHOUT AN EXCEPTION (each has a test)
  1. ``{did: None}`` or ``{did: []}`` accepted, so the enrolled signer gets ``None``
     -> ``test_a_listed_signer_without_a_key_is_refused``
  2. an unknown ``kid`` of a listed signer answered with ``None`` or another
     signer's key -> ``test_an_unknown_kid_gets_the_signers_own_key``
  3. ``PQContext(..., trust_inline_pub=1)`` with a bare resolver accepted
     -> ``test_a_directly_built_context_refuses_an_unmarked_resolver``
"""

from __future__ import annotations

import sys
from typing import Any

import pytest
from pq_support import ed25519, ml_dsa, multikey_of, require_pq

from sm_oversight import is_issuer_aware, pq_issuer_key_resolver
from sm_oversight.pq import (
    MAX_KEYS_PER_SIGNER,
    PQ_ISSUER_AWARE_MARKER,
    PQContext,
    PQUnavailableError,
    issuer_key_resolver,
)

A, B = ed25519("helper a"), ed25519("helper b")


def _bare(signer_did: str, alg: str, kid: str) -> bytes | None:
    return None


# ── the trust-on-first-use refusal on a hand-built context (no extra needed) ──


@pytest.mark.parametrize("switch", [True, 1, "yes"])
def test_a_directly_built_context_refuses_an_unmarked_resolver(switch: Any) -> None:
    with pytest.raises(ValueError, match=PQ_ISSUER_AWARE_MARKER) as err:
        PQContext("pq-required", _bare, None, switch, None)
    assert "pq_issuer_key_resolver" in str(err.value)


def test_a_directly_built_context_with_a_marked_or_no_resolver_is_allowed() -> None:
    assert PQContext("pq-required", None, None, True, None).trust_inline_pub is True
    assert PQContext("pq-required", issuer_key_resolver({}), None, True, None).resolver is not None
    assert PQContext("pq-required", _bare, None, False, None).trust_inline_pub is False


def test_is_issuer_aware_fails_closed() -> None:
    class Hostile:
        def __call__(self, signer_did: str, alg: str, kid: str) -> bytes | None:
            return None

        def __getattr__(self, name: str) -> Any:
            raise RuntimeError(name)

    assert is_issuer_aware(Hostile()) is False
    assert is_issuer_aware(_bare) is False


# ── pq_issuer_key_resolver: refusals (no extra needed) ──────────────────────


@pytest.mark.parametrize(
    ("trusted", "error"),
    [
        ({A.did: None}, TypeError),
        ({A.did: []}, ValueError),
        ({A.did: ()}, ValueError),
        ({A.did: "z6Mk"}, TypeError),
        ({A.did: b"\x00" * 1952}, TypeError),
        ({A.did: 7}, TypeError),
        ({"not-a-did": ["z6Mk"]}, ValueError),
        ({7: ["z6Mk"]}, ValueError),
        ({"did:key:" + "z" * 80: ["z6Mk"]}, ValueError),
        ([(A.did, ["z6Mk"])], TypeError),
        (None, TypeError),
    ],
)
def test_the_suite_helper_refuses_a_malformed_map(trusted: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        pq_issuer_key_resolver(trusted)


def test_a_listed_signer_without_a_key_is_refused() -> None:
    """``{did: None}`` and ``{did: []}`` would make an enrolled signer answer
    ``None``: refused when the resolver is built, with or without the extra."""
    with pytest.raises(TypeError, match=A.did):
        pq_issuer_key_resolver({A.did: None})
    with pytest.raises(ValueError, match="no key"):
        pq_issuer_key_resolver({A.did: []})
    with pytest.raises(TypeError, match=A.did):
        issuer_key_resolver({A.did: None})  # type: ignore[dict-item]


def test_the_suite_helper_needs_the_extra_only_to_decode_a_key(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setitem(sys.modules, "sm_signing", None)
    assert is_issuer_aware(pq_issuer_key_resolver({})) is True
    with pytest.raises(PQUnavailableError, match="pq"):
        pq_issuer_key_resolver({A.did: ["z6Mk"]})


# ── issuer_key_resolver (raw bytes): refusals (no extra needed) ─────────────


@pytest.mark.parametrize(
    ("keys", "error"),
    [
        ({A.did: None}, TypeError),
        ({A.did: b""}, ValueError),
        ({A.did: b"\x00" * 32}, ValueError),
        ({A.did: "z6Mk"}, TypeError),
        ({A.did: [b"\x00" * 1952]}, TypeError),
        ({"not-a-did": b"\x00" * 1952}, ValueError),
        ([(A.did, b"\x00" * 1952)], TypeError),
    ],
)
def test_the_raw_helper_refuses_a_malformed_map(keys: Any, error: type[Exception]) -> None:
    with pytest.raises(error):
        issuer_key_resolver(keys)


@pytest.mark.parametrize("size", [1312, 1952, 2592])
def test_the_raw_helper_takes_each_ml_dsa_key_size(size: int) -> None:
    key = bytes(range(256)) * (size // 256) + bytes(size % 256)
    resolve = issuer_key_resolver({A.did: key})
    assert resolve(A.did, "ml-dsa-65", "any") == key
    assert resolve(B.did, "ml-dsa-65", "any") is None


# ── pq_issuer_key_resolver: answers (needs the extra) ───────────────────────


@pytest.fixture
def keys() -> dict[str, Any]:
    require_pq()
    return {
        "a": ml_dsa("helper a"),
        "a2": ml_dsa("helper a2", "ml-dsa-87"),
        "b": ml_dsa("helper b"),
    }


def _kid(signer: Any) -> str:
    from sm_signing import key_id

    return str(key_id(signer.public_key_bytes()))


def test_the_suite_map_is_accepted_and_marked(keys: dict[str, Any]) -> None:
    resolve = pq_issuer_key_resolver({A.did: [multikey_of(keys["a"]), multikey_of(keys["a2"])]})
    assert getattr(resolve, PQ_ISSUER_AWARE_MARKER) is True
    assert resolve(A.did, "ml-dsa-65", _kid(keys["a"])) == keys["a"].public_key_bytes()
    assert resolve(A.did, "ml-dsa-87", _kid(keys["a2"])) == keys["a2"].public_key_bytes()
    assert resolve(B.did, "ml-dsa-65", _kid(keys["b"])) is None


def test_an_unknown_kid_gets_the_signers_own_key(keys: dict[str, Any]) -> None:
    """Substitute style: never ``None`` and never another signer's key, so the entry
    fails ``kid-mismatch``."""
    resolve = pq_issuer_key_resolver(
        {A.did: [multikey_of(keys["a"]), multikey_of(keys["a2"])], B.did: [multikey_of(keys["b"])]}
    )
    attacker = ml_dsa("helper attacker")
    assert resolve(A.did, "ml-dsa-65", _kid(attacker)) == keys["a"].public_key_bytes()
    assert resolve(A.did, "ml-dsa-87", _kid(attacker)) == keys["a2"].public_key_bytes()
    assert resolve(A.did, "ml-dsa-44", _kid(attacker)) in {
        keys["a"].public_key_bytes(),
        keys["a2"].public_key_bytes(),
    }
    # B asked with A's kid: B's own key, never A's.
    assert resolve(B.did, "ml-dsa-65", _kid(keys["a"])) == keys["b"].public_key_bytes()


def test_the_suite_helper_refuses_keys_that_are_not_ml_dsa(keys: dict[str, Any]) -> None:
    from sm_signing import SigAlg, multikey_encode

    ed = str(multikey_encode(SigAlg.ED25519, bytes(32)))
    with pytest.raises(ValueError, match="not an ML-DSA public key"):
        pq_issuer_key_resolver({A.did: [ed]})
    with pytest.raises(ValueError, match="not a multibase ML-DSA public key"):
        pq_issuer_key_resolver({A.did: ["not multibase"]})
    with pytest.raises(ValueError, match="not a multibase ML-DSA public key"):
        pq_issuer_key_resolver({A.did: [multikey_of(keys["a"]), b"raw"]})
    with pytest.raises(ValueError, match="more than"):
        pq_issuer_key_resolver({A.did: [multikey_of(keys["a"])] * (MAX_KEYS_PER_SIGNER + 1)})
