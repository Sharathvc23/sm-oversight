"""sm-oversight — Human Oversight Protocol.

Signed approve / deny / escalate gestures with M-of-N quorum, forming an auditable
ARP receipt chain (agent proposed → humans reviewed → decision recorded). The
approve gesture is an ARP authority grant, so an executed action that references it
is verifiably human-approved (EU AI Act Art. 14).

    from sm_oversight import build_oversight_approval, add_witness, verify_quorum
    from sm_oversight.exact import propose, decide, vote, preflight
    from sm_oversight.executor import Executor

Permission for a privileged write comes from the exact-action path (``exact`` +
``Executor``). ``verify_oversight`` is the deprecated 0.1 gate and always denies;
``verify.inspect_legacy`` reads 0.1 records as historical evidence only.

Composes ``sm-arp`` >= 0.4 (receipts, one detached-witness canonicalization rule,
authority chain).

Every signed record can also carry an optional post-quantum (ML-DSA, FIPS 204)
signature next to its Ed25519 signature: pass ``pq_signer`` when issuing and
``pq_policy`` when verifying (``sm_oversight.pq``; the ``pq`` extra). Without
``pq_signer`` every record is byte-for-byte what it was before.
"""

from __future__ import annotations

from .context import APPROVED, DENIED, ESCALATED, OVERSIGHT_KEY
from .gesture import build_oversight_approval, build_oversight_decision
from .pq import (
    PQ_EXTENSION_KEY,
    PQ_ISSUER_AWARE_MARKER,
    PQ_POLICIES,
    PQCheck,
    PQKeyResolver,
    PQUnavailableError,
    is_issuer_aware,
    pq_available,
    pq_issuer_key_resolver,
)
from .quorum import QuorumResult, add_witness, verify_quorum
from .verify import OversightResult, verify_oversight

__version__ = "0.4.0"

__all__ = [
    "APPROVED",
    "DENIED",
    "ESCALATED",
    "OVERSIGHT_KEY",
    "PQ_EXTENSION_KEY",
    "PQ_ISSUER_AWARE_MARKER",
    "PQ_POLICIES",
    "OversightResult",
    "PQCheck",
    "PQKeyResolver",
    "PQUnavailableError",
    "QuorumResult",
    "add_witness",
    "build_oversight_approval",
    "build_oversight_decision",
    "is_issuer_aware",
    "pq_available",
    "pq_issuer_key_resolver",
    "verify_oversight",
    "verify_quorum",
]
