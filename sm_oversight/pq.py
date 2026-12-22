"""Optional post-quantum (ML-DSA, FIPS 204) signatures on oversight records.

Every oversight record keeps its Ed25519 signature. A record MAY also carry one
or more ML-DSA signatures in a container that follows the hybrid profile
``sm-signing/hybrid/v1``::

    {"v": 1, "signatures": [
        {"alg": "ml-dsa-65", "kid": "sha256:<64 hex>", "sig": "<base64>", "pub": "<multibase>"}
    ]}

Two kinds of record carry it, in two places (SPEC.md, "Post-quantum signatures"):

* **Receipts** (proposal, decision, executor outcome, approve / deny / escalate
  gesture, executed action). The container is stored under
  ``extensions["stellarminds.ai.hybrid_signatures"]``, the receipt's sanctioned
  extension point, which is inside the signed body. Signing is nested: the
  ML-DSA signature is made first, the Ed25519 signature then covers the whole
  container. Removing or changing it breaks the Ed25519 signature.
* **Co-signatures** (a ``vote`` of the exact path, a witness entry of the legacy
  quorum). Their Ed25519 signature is over fixed bytes that have no extension
  point, so the container travels next to it: as the member
  ``hybrid_signatures`` of a vote, and for a witness in ``witness_pq``, a map from
  witness DID to container kept next to the gesture (the ARP witness entry admits
  no other member; see ``quorum``). It is NOT covered by the
  Ed25519 signature: removing it leaves a valid classical co-signature. Because
  of that, a co-signature's own ``pub`` is never trusted and never pinned, whatever
  ``pq_trust_inline_pub`` says; its key must come from the resolver or a pin.

The profile itself (container layout, signing input, policies, key binding) is
implemented by the ``sm-signing`` package, installed by the optional ``pq``
extra (``pip install 'sm-oversight[pq]'``). It is imported lazily: importing
``sm_oversight`` and issuing or verifying a record without a container never
imports it. Without it a container cannot be checked; ``auto`` then accepts on
the Ed25519 signature and says so (``not-checked`` / ``backend-unavailable``),
``pq-required`` rejects.

A post-quantum key is trusted **for one signer**. The verifier's resolver is
called as ``resolver(signer_did, alg, kid)`` where ``signer_did`` is the Ed25519
``did:key`` that signed the record being checked (a receipt's ``issuer_did``, a
vote's ``signer``, a witness's ``witness_did``), and a pin is looked up under
that same identity.
"""

from __future__ import annotations

import base64
import hashlib
import threading
import time
from collections.abc import Callable, Iterable, Mapping, Sequence
from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, cast

import jcs
from sm_arp import canonical_bytes, issue_receipt, pubkey_from_did

if TYPE_CHECKING:
    from sm_signing import BindingStore, PinnedBinding, SigAlg, Signer

#: The ``extensions`` key of a receipt that holds the hybrid container.
PQ_EXTENSION_KEY = "stellarminds.ai.hybrid_signatures"

#: The member of a vote that holds the hybrid container (and of a witness entry,
#: in gestures written before witnesses' containers moved to ``witness_pq``).
COSIGNATURE_MEMBER = "hybrid_signatures"

#: Purpose tag of a co-signature's post-quantum signing input (see
#: :func:`cosignature_signing_bytes`).
COSIGNATURE_PURPOSE = "sm-oversight/hybrid-cosignature/v1"

#: The hybrid profile the container follows.
PQ_PROFILE = "sm-signing/hybrid/v1"

#: Verification policies. ``auto`` is the default.
PQ_POLICIES = ("classical", "auto", "pq-required")

#: What this package passes to sm-arp's verifiers. sm-arp (0.5 and later) checks a
#: receipt's post-quantum container itself under its own ``pq_policy`` (default
#: ``auto``), but here the caller's policy, resolver and pins are applied by
#: :class:`PQContext` to every record a verdict rests on. sm-arp is told to check
#: only the Ed25519 signature, so the caller's settings stay the only post-quantum
#: check.
ARP_PQ_POLICY = "classical"

#: ``pq_status`` values. ``not-checked`` is never ``verified``.
PQ_VERIFIED = "verified"
PQ_FAILED = "failed"
PQ_NOT_CHECKED = "not-checked"
PQ_STATUSES = (PQ_VERIFIED, PQ_FAILED, PQ_NOT_CHECKED)

#: ``pq_reason`` when the post-quantum check did not run: verification stopped
#: before it.
PQ_NOT_EVALUATED = "not-evaluated"

#: ``pq_reason`` of a rejected verdict whose records checked so far all verified:
#: a rejected verdict is never reported ``verified``.
PQ_VERDICT_REJECTED = "verdict-rejected"

#: ``pq_key_source`` values: where the ML-DSA key behind ``pq_status`` came from.
PQ_KEY_RESOLVER = "resolver"
PQ_KEY_PINNED = "pinned"
PQ_KEY_INLINE = "inline"
PQ_KEY_SOURCES = (PQ_KEY_RESOLVER, PQ_KEY_PINNED, PQ_KEY_INLINE)

#: Record roles reported in :class:`PQCheck`.
ROLE_PROPOSAL = "proposal"
ROLE_DECISION = "decision"
ROLE_OUTCOME = "outcome"
ROLE_VOTE = "vote"
ROLE_GESTURE = "gesture"
ROLE_ACTION = "action"
ROLE_WITNESS = "witness"
COSIGNATURE_ROLES = (ROLE_VOTE, ROLE_WITNESS)

#: Longest identity accepted before it is decoded. An Ed25519 ``did:key`` has 56
#: characters; a longer value is refused without base58-decoding it.
MAX_DID_CHARS = 64

#: ``resolver(signer_did, alg, kid) -> bytes | None``: the raw ML-DSA public key
#: the verifier trusts **for that signer**, or ``None``. ``signer_did`` is the
#: Ed25519 identity that signed the record being checked. A resolver must never
#: answer for one signer with a key it holds for another. The simplest correct
#: resolver is a map from signer to keys (:func:`pq_issuer_key_resolver`). If it
#: raises or returns something other than bytes or ``None``, the record is
#: rejected (``resolver-error``).
#:
#: ``pq_trust_inline_pub=True`` together with a resolver needs a resolver marked
#: issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`): one built by
#: :func:`pq_issuer_key_resolver` (or :func:`issuer_key_resolver`), or one
#: the caller has marked after making sure it never returns ``None`` for a signer
#: it holds keys for. A resolver that answers ``None`` for an enrolled signer's
#: unknown ``kid`` cannot be told apart from one that has never heard of the
#: signer, and trust on first use would then let a receipt's own ``pub`` stand in
#: for the enrolled key.
PQKeyResolver = Callable[[str, str, str], bytes | None]

#: The attribute that marks a key resolver as issuer-aware. Set to ``True`` by
#: :func:`pq_issuer_key_resolver` on what it returns; a caller may set it on a
#: resolver of their own that follows the same rule. Trust on first use
#: (``pq_trust_inline_pub=True``) together with a resolver is refused unless the
#: resolver carries it.
PQ_ISSUER_AWARE_MARKER = "__sm_pq_issuer_aware__"

_INSTALL_HINT = "install the 'pq' extra: pip install 'sm-oversight[pq]'"


class PQUnavailableError(RuntimeError):
    """A post-quantum operation was requested but the ``pq`` extra is not installed."""


@dataclass(frozen=True)
class PQCheck:
    """What one record's container establishes, once its Ed25519 signature verified."""

    #: ``proposal`` / ``decision`` / ``outcome`` / ``gesture`` / ``action`` /
    #: ``vote`` / ``witness``.
    role: str
    #: The Ed25519 identity that signed the record ("" when it is not a string).
    signer: str
    #: The decision under the policy.
    accepted: bool
    #: The record carries a container.
    present: bool
    #: ``verified`` / ``failed`` / ``not-checked``.
    status: str
    #: Why ``status`` is what it is.
    reason: str
    #: One sentence for a human.
    detail: str
    #: ``resolver`` / ``pinned`` / ``inline``, or ``None`` when no key was used.
    key_source: str | None = None
    #: The binding store held a pin for the signer, so a verified signature from
    #: the pinned key was required, under ``auto`` as well.
    pin_required: bool = False


def did_ok(value: object) -> bool:
    """Whether ``value`` is a string short enough to be decoded as a ``did:key``."""
    return isinstance(value, str) and 0 < len(value) <= MAX_DID_CHARS


def check_policy(policy: object) -> str:
    """Return ``policy`` if it names a policy; raise ``ValueError`` otherwise.

    The policy is the verifier's choice; an unknown name is a programming error
    and must never silently select a weaker policy.
    """
    if not isinstance(policy, str) or policy not in PQ_POLICIES:
        raise ValueError(f"unknown pq_policy {policy!r}; expected one of {PQ_POLICIES}")
    return policy


def _load_verify_hybrid() -> Callable[..., Any] | None:
    """``sm_signing.verify_hybrid``, or ``None`` when the ``pq`` extra is missing.

    ``KeySource`` is imported with it on purpose: it exists only in releases that
    apply the trusted-key rule of ``pq-required``, never pin implicitly and bound
    their input. An older install is treated as absent.
    """
    try:
        from sm_signing import KeySource, verify_hybrid  # noqa: F401
    except ImportError:
        return None
    return cast(Callable[..., Any], verify_hybrid)


def pq_available() -> bool:
    """Whether the hybrid profile implementation (the ``pq`` extra) can be imported."""
    return _load_verify_hybrid() is not None


def _require_implementation(what: str) -> None:
    if _load_verify_hybrid() is None:
        raise PQUnavailableError(f"{what} needs the hybrid profile implementation; {_INSTALL_HINT}")


# ── carriers and signing inputs ─────────────────────────────────────────────


def find_container(receipt: object) -> tuple[bool, Any]:
    """``(present, value)`` for the container of a receipt. Never raises."""
    if not isinstance(receipt, dict):
        return False, None
    extensions = receipt.get("extensions")
    if not isinstance(extensions, dict) or PQ_EXTENSION_KEY not in extensions:
        return False, None
    return True, extensions[PQ_EXTENSION_KEY]


def find_cosignature_container(entry: object) -> tuple[bool, Any]:
    """``(present, value)`` for the container of a vote or witness entry."""
    if not isinstance(entry, dict) or COSIGNATURE_MEMBER not in entry:
        return False, None
    return True, entry[COSIGNATURE_MEMBER]


def _receipt_canonical_for(receipt: Mapping[str, Any]) -> Callable[[dict[str, Any]], bytes]:
    """``container -> bytes``: the receipt's issuer-signed canonical bytes
    (``sm_arp.canonical_bytes(..., include_signature=False)``) with ``container``
    in place of the one it carries."""

    def canonical_for(container: dict[str, Any]) -> bytes:
        body = dict(receipt)
        extensions = receipt.get("extensions")
        body["extensions"] = {
            **(extensions if isinstance(extensions, dict) else {}),
            PQ_EXTENSION_KEY: container,
        }
        return canonical_bytes(body, include_signature=False)

    return canonical_for


def cosignature_signing_bytes(
    role: str, signer: str, message: bytes, container: Mapping[str, Any]
) -> bytes:
    """``C`` for a co-signature: the bytes its ML-DSA signatures cover, before the
    profile prefix ``sm-signing/hybrid/v1\\x00`` is added.

    ``COSIGNATURE_PURPOSE``, one zero byte, then the RFC 8785 (JCS) bytes of
    ``{"hybrid_signatures": <container without sig>, "message_digest":
    "sha256:<hex of SHA-256(message)>", "role": role, "signer": signer}``, where
    ``message`` is exactly what the Ed25519 co-signature signs. The role and the
    signer are named, so a signature cannot move between a vote and a witness or
    between reviewers.
    """
    payload = {
        "hybrid_signatures": dict(container),
        "message_digest": "sha256:" + hashlib.sha256(message).hexdigest(),
        "role": role,
        "signer": signer,
    }
    return COSIGNATURE_PURPOSE.encode("ascii") + b"\x00" + cast(bytes, jcs.canonicalize(payload))


def receipt_pq_signing_input(receipt: Mapping[str, Any]) -> bytes:
    """The exact bytes an ML-DSA key signs for a hybrid receipt. Needs the extra."""
    present, container = find_container(receipt)
    if not present:
        raise ValueError(f"receipt has no {PQ_EXTENSION_KEY!r} extension")
    _require_implementation("computing the post-quantum signing input")
    from sm_signing import hybrid_signing_input, strip_signatures

    message: bytes = hybrid_signing_input(
        _receipt_canonical_for(receipt)(strip_signatures(container))
    )
    return message


def _signed_container(
    signers: Signer | Sequence[Signer],
    canonical_for: Callable[[dict[str, Any]], bytes],
    include_pub: bool,
) -> dict[str, Any]:
    if not isinstance(include_pub, bool):
        raise TypeError(f"include_pq_pub must be a bool, got {type(include_pub).__name__}")
    _require_implementation("issuing a post-quantum signature")
    from sm_signing import complete_container, prepare_container

    prepared: dict[str, Any] = prepare_container(signers, include_pub=include_pub)
    completed: dict[str, Any] = complete_container(prepared, signers, canonical_for(prepared))
    return completed


def hybridize_receipt(
    issuer: Any,
    receipt: dict[str, Any],
    pq_signer: Signer | Sequence[Signer],
    *,
    include_pub: bool = True,
) -> dict[str, Any]:
    """Return ``receipt`` (just issued by ``issuer``) re-signed as a hybrid receipt.

    Nested order (``sm-signing/hybrid/v1``): the container, without ``sig``, is put
    under ``extensions``; the ML-DSA signatures are made over the profile prefix
    and the receipt's canonical bytes without ``signature``; then the Ed25519
    ``signature`` is computed again, over a body that includes the full container.
    ``issuer`` is the ``sm_arp.Identity`` that issued ``receipt``.
    """
    body = {k: v for k, v in receipt.items() if k != "signature"}
    extensions = body.get("extensions")
    if extensions is not None and not isinstance(extensions, dict):
        raise ValueError("extensions must be an object")
    if extensions and PQ_EXTENSION_KEY in extensions:
        raise ValueError(f"receipt already has a {PQ_EXTENSION_KEY!r} extension")
    container = _signed_container(pq_signer, _receipt_canonical_for(body), include_pub)
    body["extensions"] = {**(extensions or {}), PQ_EXTENSION_KEY: container}
    signature = issuer.sign(canonical_bytes(body, include_signature=False))
    body["signature"] = base64.b64encode(signature).decode("ascii")
    return body


def issue(
    issuer: Any,
    pq_signer: Signer | Sequence[Signer] | None,
    include_pq_pub: bool,
    **kwargs: Any,
) -> dict[str, Any]:
    """``sm_arp.issue_receipt(issuer, **kwargs)``, made hybrid when ``pq_signer`` is
    given. Without it the result is exactly what ``issue_receipt`` returns."""
    receipt: dict[str, Any] = issue_receipt(issuer, **kwargs)
    if pq_signer is None:
        return receipt
    return hybridize_receipt(issuer, receipt, pq_signer, include_pub=include_pq_pub)


def cosignature_container(
    role: str,
    signer: str,
    message: bytes,
    pq_signer: Signer | Sequence[Signer],
    *,
    include_pub: bool = True,
) -> dict[str, Any]:
    """The signed container for a vote or witness entry (see
    :func:`cosignature_signing_bytes`)."""
    if role not in COSIGNATURE_ROLES:
        raise ValueError(f"unknown co-signature role {role!r}")

    def canonical_for(container: dict[str, Any]) -> bytes:
        return cosignature_signing_bytes(role, signer, message, container)

    return _signed_container(pq_signer, canonical_for, include_pub)


# ── verification ─────────────────────────────────────────────────────────────


def is_issuer_aware(resolver: object) -> bool:
    """Whether ``resolver`` carries :data:`PQ_ISSUER_AWARE_MARKER` set to ``True``
    (not merely truthy). A resolver whose attribute lookup raises is not marked."""
    try:
        return getattr(resolver, PQ_ISSUER_AWARE_MARKER, False) is True
    except Exception:  # a resolver whose attribute lookup fails is simply not marked
        return False


def require_issuer_aware(trust_inline_pub: object, resolver: object) -> None:
    """Raise ``ValueError`` when trust on first use is asked for together with a
    resolver that is not marked issuer-aware (:func:`is_issuer_aware`).

    Any truthy ``trust_inline_pub`` counts as asking for it, so a non-``bool``
    switch that reaches a :class:`PQContext` built by hand cannot slip past this
    guard. With no resolver the switch is pure trust on first use."""
    if trust_inline_pub and resolver is not None and not is_issuer_aware(resolver):
        raise ValueError(
            "pq_trust_inline_pub=True with a pq_key_resolver needs an issuer-aware "
            "resolver: build it with sm_oversight.pq.pq_issuer_key_resolver(...), or set "
            f"{PQ_ISSUER_AWARE_MARKER} = True on a resolver that never returns None for "
            "a signer it holds keys for"
        )


#: Bounds on the maps the resolver helpers accept.
MAX_TRUSTED_SIGNERS = 10_000
MAX_KEYS_PER_SIGNER = 16
#: Longest multibase public key accepted before it is decoded (ML-DSA-87 is the
#: largest suite: a 2592-byte key, base58btc-encoded with its multicodec prefix).
MAX_PUB_CHARS = 4096
#: Raw ML-DSA public key sizes (FIPS 204): ML-DSA-44, ML-DSA-65, ML-DSA-87.
ML_DSA_PUBLIC_KEY_SIZES = (1312, 1952, 2592)


def _signer_listed(did: object) -> str:
    if not did_ok(did) or not str(did).startswith("did:key:"):
        raise ValueError(f"a signer is not a did:key of at most {MAX_DID_CHARS} characters")
    return str(did)


def pq_issuer_key_resolver(trusted: Mapping[str, Iterable[str]]) -> PQKeyResolver:
    """A :data:`PQKeyResolver` over ``trusted``: for each signer (an Ed25519
    ``did:key``), the ML-DSA public keys the verifier trusts **for that signer**,
    each written as a container's ``pub`` member is (multibase base58btc of
    ``multicodec || raw public key``). This is the map the other libraries of the
    suite take under the same name.

    It returns a key only for the signer it is listed under. Asked about a
    ``kid`` it does not hold for a listed signer, it returns one of that signer's
    keys (one of the same suite if there is one), so the entry fails
    (``kid-mismatch``) and the record is rejected under ``auto`` as well: a
    listed signer never gets ``None``. Asked about a signer it lists no key for,
    it returns ``None``. What it returns is marked issuer-aware
    (:data:`PQ_ISSUER_AWARE_MARKER`), so it may be combined with
    ``pq_trust_inline_pub=True`` (trust on first use for signers it does not
    list).

    Every value is checked when the resolver is built: ``None``, a string, an
    empty list, or anything that is not a multibase ML-DSA public key raises
    ``TypeError`` / ``ValueError`` (a listed signer with no key would answer
    ``None``, which is exactly what an issuer-aware resolver must never do for an
    enrolled signer). So do more than :data:`MAX_TRUSTED_SIGNERS` signers or
    :data:`MAX_KEYS_PER_SIGNER` keys for one. Decoding a key needs the ``pq``
    extra (:class:`PQUnavailableError` without it); an empty map does not.
    """
    if not isinstance(trusted, Mapping):
        raise TypeError(
            "trusted keys must be a mapping: signer did:key -> list of multibase public keys"
        )
    if len(trusted) > MAX_TRUSTED_SIGNERS:
        raise ValueError(f"more than {MAX_TRUSTED_SIGNERS} signers")
    held: dict[str, dict[tuple[str, str], bytes]] = {}
    for did, keys in trusted.items():
        signer = _signer_listed(did)
        if (
            keys is None
            or isinstance(keys, str | bytes | bytearray)
            or not isinstance(keys, Iterable)
        ):
            raise TypeError(f"the keys of {signer} must be a list of multibase ML-DSA public keys")
        listed = list(keys)
        if not listed:
            raise ValueError(f"{signer} is listed with no key: list at least one, or leave it out")
        if len(listed) > MAX_KEYS_PER_SIGNER:
            raise ValueError(f"more than {MAX_KEYS_PER_SIGNER} keys for {signer}")
        try:
            from sm_signing import SigningError, key_id, multikey_decode
        except ImportError as exc:
            raise PQUnavailableError(
                f"a resolver over ML-DSA public keys needs the hybrid profile; {_INSTALL_HINT}"
            ) from exc
        for encoded in listed:
            if not isinstance(encoded, str) or not 0 < len(encoded) <= MAX_PUB_CHARS:
                raise ValueError(f"a key of {signer} is not a multibase ML-DSA public key")
            try:
                alg, raw = multikey_decode(encoded)
            except (ValueError, SigningError) as exc:
                raise ValueError(
                    f"a key of {signer} is not a multibase ML-DSA public key: {exc}"
                ) from exc
            if not alg.is_post_quantum:
                raise ValueError(f"a key of {signer} is an {alg} key, not an ML-DSA public key")
            held.setdefault(signer, {})[(str(alg), str(key_id(raw)))] = bytes(raw)

    def resolve(signer_did: str, alg: str, kid: str) -> bytes | None:
        keys = held.get(signer_did)
        if not keys:
            return None
        found = keys.get((str(alg), kid))
        if found is not None:
            return found
        same_suite = [k for (a, _), k in keys.items() if a == str(alg)]
        return same_suite[0] if same_suite else next(iter(keys.values()))

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


def issuer_key_resolver(keys: Mapping[str, bytes]) -> PQKeyResolver:
    """A resolver over ``{signer_did: raw ML-DSA public key}``: one key per
    signer, as raw bytes. :func:`pq_issuer_key_resolver` takes the suite's map of
    multibase keys instead; both build the same kind of resolver.

    It answers for a signer only with that signer's own key, whatever ``kid`` is
    asked: an entry signed by another key then fails ``kid-mismatch`` instead of
    falling back to the record's own ``pub``. A listed signer never gets ``None``,
    so what it returns is marked issuer-aware (:data:`PQ_ISSUER_AWARE_MARKER`) and
    may be combined with ``pq_trust_inline_pub=True`` (trust on first use for
    signers it does not list).

    Every value is checked when the resolver is built: anything but bytes of an
    ML-DSA public key's size (``None`` included) raises ``TypeError`` /
    ``ValueError``.
    """
    if not isinstance(keys, Mapping):
        raise TypeError("keys must be a mapping: signer did:key -> raw ML-DSA public key bytes")
    if len(keys) > MAX_TRUSTED_SIGNERS:
        raise ValueError(f"more than {MAX_TRUSTED_SIGNERS} signers")
    table: dict[str, bytes] = {}
    for did, key in keys.items():
        signer = _signer_listed(did)
        if not isinstance(key, bytes | bytearray | memoryview):
            raise TypeError(
                f"the key of {signer} must be raw ML-DSA public key bytes, got {type(key).__name__}"
            )
        if len(key) not in ML_DSA_PUBLIC_KEY_SIZES:
            raise ValueError(
                f"the key of {signer} is {len(key)} bytes, not an ML-DSA public key "
                f"({', '.join(map(str, ML_DSA_PUBLIC_KEY_SIZES))} bytes)"
            )
        table[signer] = bytes(key)

    def resolve(signer_did: str, alg: str, kid: str) -> bytes | None:
        return table.get(signer_did)

    setattr(resolve, PQ_ISSUER_AWARE_MARKER, True)
    return resolve


class PinStage:
    """A binding store that holds new pins back until the verdict is in.

    Reads go through to the verifier's store. A pin requested during a
    verification (``pq_pin_new``) is recorded here, is visible to the rest of that
    verification, and is written by :meth:`commit` only after every check of the
    whole verification accepted. A rejected record leaves the store as it was.
    """

    def __init__(self, store: BindingStore) -> None:
        self._store = store
        self._staged: dict[str, PinnedBinding] = {}

    def get(self, subject: str) -> PinnedBinding | None:
        staged = self._staged.get(subject)
        return staged if staged is not None else self._store.get(subject)

    def pin(self, subject: str, alg: SigAlg, kid: str, *, pub: str | None = None) -> PinnedBinding:
        from sm_signing import BindingConflict, PinnedBinding

        existing = self.get(subject)
        if existing is not None:
            if (existing.alg, existing.kid) == (alg, kid):
                return existing
            raise BindingConflict(
                f"{subject} is already pinned to {existing.alg} {existing.kid}; "
                f"refusing {alg} {kid}"
            )
        binding = PinnedBinding(subject=subject, alg=alg, kid=kid, first_seen=time.time(), pub=pub)
        self._staged[subject] = binding
        return binding

    def snapshot(self) -> dict[str, PinnedBinding]:
        return dict(self._staged)

    def restore(self, snapshot: dict[str, PinnedBinding]) -> None:
        self._staged = dict(snapshot)

    def discard(self) -> None:
        """Drop every staged pin without writing it."""
        self._staged = {}

    def commit(self) -> str | None:
        """Write the staged pins, all or none. ``None`` on success, else why one
        was refused (and then none was written by this call).

        Every staged subject is checked against the store before the first write,
        and commits made through this module are serialised, so two
        verifications in one process cannot interleave their pins. The
        ``BindingStore`` protocol has no way to remove a pin, so one case remains:
        a pin for one of these subjects written by other code between the check
        and the write. Then this verdict is rejected; pins of the other subjects
        already written stay, and each of them is a key that verified for its
        own signer under a resolver, a pin, or explicit trust on first use.
        """
        from sm_signing import BindingConflict

        staged, self._staged = self._staged, {}
        with _COMMIT_LOCK:
            for subject, binding in staged.items():
                current = self._store.get(subject)
                if current is not None and (current.alg, current.kid) != (
                    binding.alg,
                    binding.kid,
                ):
                    return (
                        f"{subject} was pinned to {current.alg} {current.kid} while this "
                        f"record was being verified; refusing {binding.alg} {binding.kid}"
                    )
            for subject, binding in staged.items():
                try:
                    written = self._store.pin(subject, binding.alg, binding.kid, pub=binding.pub)
                except BindingConflict as exc:
                    return str(exc)
                if (written.alg, written.kid) != (binding.alg, binding.kid):
                    return (
                        f"{subject} is pinned to {written.alg} {written.kid}; "
                        f"refusing {binding.alg} {binding.kid}"
                    )
        return None


#: Serialises :meth:`PinStage.commit` within the process (see its docstring).
_COMMIT_LOCK = threading.Lock()


_SOURCE_STRENGTH = {PQ_KEY_INLINE: 0, PQ_KEY_PINNED: 1, PQ_KEY_RESOLVER: 2}


def pq_fields(checks: Sequence[PQCheck]) -> dict[str, Any]:
    """The aggregate post-quantum fields of a verdict over ``checks`` (one per
    signed record the verdict rests on).

    ``pq_status`` is ``verified`` only when every record's post-quantum signature
    verified, ``failed`` when any failed, ``not-checked`` otherwise; ``pq_reason``
    and ``pq_key_source`` are those of the record that decided it (for
    ``verified``, the weakest key source). ``pq_present`` is true when any record
    carried a container.
    """
    if not checks:
        return {
            "pq_present": False,
            "pq_status": PQ_NOT_CHECKED,
            "pq_reason": PQ_NOT_EVALUATED,
            "pq_detail": "",
            "pq_key_source": None,
            "pq_checks": (),
        }
    present = any(c.present for c in checks)
    decider = next((c for c in checks if c.status == PQ_FAILED), None)
    if decider is None:
        decider = next((c for c in checks if c.status != PQ_VERIFIED), None)
    if decider is None:
        sources = [c.key_source for c in checks if c.key_source is not None]
        weakest = min(sources, key=lambda s: _SOURCE_STRENGTH.get(s, -1), default=None)
        return {
            "pq_present": present,
            "pq_status": PQ_VERIFIED,
            "pq_reason": "verified",
            "pq_detail": f"every post-quantum signature verified ({len(checks)} signed records)",
            "pq_key_source": weakest,
            "pq_checks": tuple(checks),
        }
    return {
        "pq_present": present,
        "pq_status": decider.status,
        "pq_reason": decider.reason,
        "pq_detail": f"{decider.role} signed by {decider.signer or '?'}: {decider.detail}",
        "pq_key_source": decider.key_source,
        "pq_checks": tuple(checks),
    }


def status_line(result: Any) -> str:
    """One line for a tool to print about a verdict's post-quantum status.

    Never says "verified" for a signature that was present but not checked, nor
    for a rejected verdict.
    """
    status = getattr(result, "pq_status", PQ_NOT_CHECKED)
    reason = getattr(result, "pq_reason", PQ_NOT_EVALUATED)
    detail = getattr(result, "pq_detail", "")
    if getattr(result, "ok", None) is False:
        stage = getattr(result, "stage", "?")
        if status == PQ_FAILED:
            return (
                f"verdict REJECTED (stage {stage}); post-quantum signature FAILED "
                f"({reason}): {detail}"
            )
        return (
            f"verdict REJECTED (stage {stage}); no post-quantum result is claimed for a "
            f"rejected verdict ({reason})"
        )
    if status == PQ_VERIFIED:
        source = getattr(result, "pq_key_source", None)
        if source == PQ_KEY_INLINE:
            return (
                "post-quantum signatures verify, but at least one only under a key the record "
                "itself carries (inline), which is not a trusted key"
            )
        return f"post-quantum signatures verified (weakest key source: {source})"
    if status == PQ_FAILED:
        return f"post-quantum signature FAILED ({reason}): {detail}"
    if getattr(result, "pq_present", False):
        return f"post-quantum signature present, NOT checked ({reason}): {detail}"
    return f"no post-quantum signature checked; Ed25519 only ({reason})"


@dataclass
class PQContext:
    """The post-quantum arguments of one verification, validated once and handed
    unchanged to every check it makes (each receipt, vote and witness)."""

    policy: str
    resolver: PQKeyResolver | None
    #: The caller's store, or the :class:`PinStage` in front of it.
    store: Any
    trust_inline_pub: bool
    stage: PinStage | None
    checks: list[PQCheck] = field(default_factory=list)

    def __post_init__(self) -> None:
        # A PQContext built directly, not through :meth:`of`, gets the same refusal.
        require_issuer_aware(self.trust_inline_pub, self.resolver)

    @classmethod
    def of(
        cls,
        pq_policy: str = "auto",
        pq_key_resolver: PQKeyResolver | None = None,
        pq_binding_store: BindingStore | None = None,
        pq_trust_inline_pub: bool = False,
        pq_pin_new: bool = False,
    ) -> PQContext:
        """Validate the arguments. Raises for programming errors: an unknown
        policy, a non-``bool`` switch, ``pq_pin_new`` without a store, a switch
        with ``classical`` (where it could do nothing), a resolver that is not
        callable, a store without ``get``/``pin``."""
        check_policy(pq_policy)
        for name, value in (
            ("pq_trust_inline_pub", pq_trust_inline_pub),
            ("pq_pin_new", pq_pin_new),
        ):
            if not isinstance(value, bool):
                raise TypeError(f"{name} must be a bool, got {type(value).__name__}")
            if value and pq_policy == "classical":
                raise ValueError(f"{name} has no effect under pq_policy='classical'")
        if pq_pin_new and pq_binding_store is None:
            raise ValueError("pq_pin_new needs pq_binding_store: there is nowhere to pin a key")
        if pq_key_resolver is not None and not callable(pq_key_resolver):
            raise TypeError(
                "pq_key_resolver must be callable: (signer_did, alg, kid) -> key bytes or None"
            )
        require_issuer_aware(pq_trust_inline_pub, pq_key_resolver)
        if pq_binding_store is not None and not (
            callable(getattr(pq_binding_store, "get", None))
            and callable(getattr(pq_binding_store, "pin", None))
        ):
            raise TypeError(
                "pq_binding_store must provide get(subject) and pin(subject, alg, kid, *, pub=None)"
            )
        stage = PinStage(pq_binding_store) if pq_pin_new and pq_binding_store is not None else None
        store = stage if stage is not None else pq_binding_store
        return cls(pq_policy, pq_key_resolver, store, pq_trust_inline_pub, stage)

    # -- checks ---------------------------------------------------------------

    def receipt(self, role: str, receipt: Mapping[str, Any]) -> PQCheck:
        """Check a receipt whose Ed25519 signature already verified."""
        present, container = find_container(receipt)
        issuer = receipt.get("issuer_did")
        checked = self._check(
            role,
            issuer,
            present,
            container,
            _receipt_canonical_for(receipt),
            inline_vouched=True,
        )
        self.checks.append(checked)
        return checked

    def record(self, checked: PQCheck) -> None:
        """Count ``checked`` as one of the records the verdict rests on."""
        self.checks.append(checked)

    def cosignature(
        self, role: str, entry: Mapping[str, Any], signer: str, message: bytes
    ) -> PQCheck:
        """Check a vote or witness entry whose Ed25519 signature already verified
        over ``message``. Unlike :meth:`receipt` it does not record the result:
        the caller calls :meth:`record` for an entry the verdict rests on."""
        present, container = find_cosignature_container(entry)

        def canonical_for(stripped: dict[str, Any]) -> bytes:
            return cosignature_signing_bytes(role, signer, message, stripped)

        return self._check(role, signer, present, container, canonical_for, inline_vouched=False)

    def _check(
        self,
        role: str,
        subject: object,
        present: bool,
        container: Any,
        canonical_for: Callable[[dict[str, Any]], bytes],
        *,
        inline_vouched: bool,
    ) -> PQCheck:
        signer = subject if isinstance(subject, str) else ""

        def made(accepted: bool, status: str, reason: str, detail: str, **kw: Any) -> PQCheck:
            return PQCheck(role, signer, accepted, present, status, reason, detail, **kw)

        if self.policy == "classical":
            return made(
                True,
                PQ_NOT_CHECKED,
                "policy-classical",
                "policy 'classical' ignores the post-quantum container",
            )
        required = self.policy == "pq-required"
        if not did_ok(subject):
            return made(False, PQ_FAILED, "invalid-subject", "signer is not a bounded did:key")
        if not present and self.store is None:
            return made(
                not required,
                PQ_NOT_CHECKED,
                "no-container",
                "the record carries no post-quantum container",
            )
        verify_hybrid = _load_verify_hybrid()
        if verify_hybrid is None:
            return self._without_implementation(made, signer, present, required)
        if present and container is None:
            return made(False, PQ_FAILED, "malformed-container", "container must be a JSON object")
        resolver = self.resolver

        def resolve(alg: Any, kid: str) -> bytes | None:
            assert resolver is not None
            return resolver(signer, str(alg), kid)

        # A key named only by the record's own `pub` is trusted only for a receipt
        # (whose Ed25519 signature covers it) and only when the verifier says so.
        # A co-signature's container is outside its Ed25519 signature, so anyone
        # relaying the record can attach a sidecar of their own: its `pub` is never
        # trusted, whatever `pq_trust_inline_pub` says.
        inline_trusted = inline_vouched and self.trust_inline_pub
        before = self.stage.snapshot() if self.stage is not None else None
        try:
            result = verify_hybrid(
                container if present else None,
                canonical_for,
                classical_ok=True,
                policy=self.policy,
                resolver=resolve if resolver is not None else None,
                binding_store=self.store,
                subject=signer if self.store is not None else None,
                trust_inline_pub=inline_trusted,
                pin_new=self.stage is not None,
            )
        except RecursionError:
            return made(False, PQ_FAILED, "malformed-container", "container is nested too deeply")
        key_source = None if result.key_source is None else str(result.key_source)
        if key_source == PQ_KEY_INLINE and not inline_trusted:
            # Never pin an inline-only key the verifier did not choose to trust.
            if self.stage is not None and before is not None:
                self.stage.restore(before)
            pinned = bool(result.pin_required)
            if not inline_vouched:
                # A co-signature: vouched for by nobody. It never decides anything,
                # not even a failure (a relay could otherwise veto a genuine vote).
                return made(
                    not required and not pinned,
                    PQ_NOT_CHECKED,
                    "key-untrusted",
                    "the co-signature's post-quantum key is named only by its own 'pub', "
                    "which its Ed25519 signature does not cover; only a resolver key "
                    "for this signer or a pin counts",
                    key_source=key_source,
                    pin_required=pinned,
                )
            if resolver is not None and str(result.pq_status) != PQ_FAILED:
                # A receipt whose key the resolver does not know for this issuer: an
                # unknown key is not an inline key.
                return made(
                    not required and not pinned,
                    PQ_NOT_CHECKED,
                    "key-untrusted",
                    "the resolver has no post-quantum key for this signer; the record's "
                    "own 'pub' is not used in its place (pq_trust_inline_pub=True would "
                    "trust it on first use)",
                    key_source=key_source,
                    pin_required=pinned,
                )
        return made(
            bool(result.accepted),
            str(result.pq_status),
            str(result.reason),
            str(result.detail),
            key_source=key_source,
            pin_required=bool(result.pin_required),
        )

    def _without_implementation(
        self, made: Callable[..., PQCheck], signer: str, present: bool, required: bool
    ) -> PQCheck:
        """The verdict without the ``pq`` extra. A pin cannot be honoured, so a
        pinned signer is rejected under ``auto`` too rather than silently undone."""
        reason = "backend-unavailable" if present else "no-container"
        detail = (
            f"the post-quantum container was not checked; {_INSTALL_HINT}"
            if present
            else "the record carries no post-quantum container"
        )
        if self.store is None:
            return made(not required, PQ_NOT_CHECKED, reason, detail)
        try:
            pubkey_from_did(signer)
        except Exception:
            return made(
                False,
                PQ_FAILED,
                "invalid-subject",
                "a binding store needs the signer to be a canonical Ed25519 did:key",
            )
        pinned = self.store.get(signer) is not None
        if pinned:
            detail = (
                f"{signer} has a pinned post-quantum key, so a verified signature from "
                f"that key is required; {detail}"
            )
        return made(
            not required and not pinned, PQ_NOT_CHECKED, reason, detail, pin_required=pinned
        )

    # -- verdict --------------------------------------------------------------

    def finish(self, ok: bool) -> tuple[dict[str, Any], str | None]:
        """The post-quantum fields for the verdict, and, for an accepted verdict
        with ``pq_pin_new``, the outcome of writing the staged pins: ``None`` when
        written (or nothing to write), else why a pin was refused. Called once,
        after every check of the whole verification. This is the only place a
        pin is written."""
        fields = pq_fields(self.checks)
        if not ok:
            if self.stage is not None:
                self.stage.discard()
            if fields["pq_status"] == PQ_VERIFIED:
                # The records checked before the rejection verified, but a rejected
                # verdict establishes nothing: never report it as verified.
                # `pq_checks` keeps the per-record results.
                fields.update(
                    pq_status=PQ_NOT_CHECKED,
                    pq_reason=PQ_VERDICT_REJECTED,
                    pq_detail=(
                        "the verdict was rejected; the post-quantum signatures of the "
                        f"{len(self.checks)} record(s) checked before that verified, "
                        "which establishes nothing for a rejected verdict"
                    ),
                    pq_key_source=None,
                )
            return fields, None
        if self.stage is None:
            return fields, None
        conflict = self.stage.commit()
        if conflict is None:
            return fields, None
        fields.update(
            pq_status=PQ_FAILED,
            pq_reason="binding-mismatch",
            pq_detail=conflict,
            pq_key_source=None,
        )
        return fields, conflict


__all__ = [
    "ARP_PQ_POLICY",
    "COSIGNATURE_MEMBER",
    "COSIGNATURE_PURPOSE",
    "MAX_DID_CHARS",
    "MAX_KEYS_PER_SIGNER",
    "MAX_PUB_CHARS",
    "MAX_TRUSTED_SIGNERS",
    "ML_DSA_PUBLIC_KEY_SIZES",
    "PQ_EXTENSION_KEY",
    "PQ_FAILED",
    "PQ_ISSUER_AWARE_MARKER",
    "PQ_KEY_INLINE",
    "PQ_KEY_PINNED",
    "PQ_KEY_RESOLVER",
    "PQ_NOT_CHECKED",
    "PQ_NOT_EVALUATED",
    "PQ_POLICIES",
    "PQ_PROFILE",
    "PQ_VERDICT_REJECTED",
    "PQ_VERIFIED",
    "PQCheck",
    "PQContext",
    "PQKeyResolver",
    "PQUnavailableError",
    "PinStage",
    "check_policy",
    "cosignature_container",
    "cosignature_signing_bytes",
    "did_ok",
    "find_container",
    "find_cosignature_container",
    "hybridize_receipt",
    "issue",
    "is_issuer_aware",
    "issuer_key_resolver",
    "pq_available",
    "pq_fields",
    "pq_issuer_key_resolver",
    "receipt_pq_signing_input",
    "require_issuer_aware",
    "status_line",
]
