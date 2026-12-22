"""Local owner review command using a separately held encrypted Ed25519 PEM."""

from __future__ import annotations

import argparse
import getpass
import json
import os
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING, Any

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from sm_arp import Identity, chain_link, verify_receipt

from .exact import PROPOSAL_LABEL, VERSION, Policy, Receipt, decide, preflight, vote
from .keys import usable_did
from .pq import (
    ARP_PQ_POLICY,
    PQ_POLICIES,
    PQ_VERIFIED,
    ROLE_PROPOSAL,
    PQContext,
    PQKeyResolver,
    did_ok,
    issuer_key_resolver,
    status_line,
)
from .quorum import HOSTILE_INPUT_ERRORS
from .verify import OversightResult, finish
from .wire import parse_bundle

if TYPE_CHECKING:
    from sm_signing import BindingStore


def review(
    proposal: Receipt,
    policy: Policy,
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> str:
    """The material request to show the owner, after checking the proposal against
    local policy. Raises ``ValueError`` for a proposal that must not be shown,
    including one the post-quantum policy rejects."""
    text, _ = review_report(
        proposal,
        policy,
        pq_policy=pq_policy,
        pq_key_resolver=pq_key_resolver,
        pq_binding_store=pq_binding_store,
        pq_trust_inline_pub=pq_trust_inline_pub,
        pq_pin_new=pq_pin_new,
    )
    return text


def review_report(
    proposal: Receipt,
    policy: Policy,
    *,
    pq_policy: str = "auto",
    pq_key_resolver: PQKeyResolver | None = None,
    pq_binding_store: BindingStore | None = None,
    pq_trust_inline_pub: bool = False,
    pq_pin_new: bool = False,
) -> tuple[str, OversightResult]:
    """:func:`review`, plus the verdict on the proposal with its post-quantum
    report (``pq_status`` etc.), for a tool to print."""
    pq = PQContext.of(pq_policy, pq_key_resolver, pq_binding_store, pq_trust_inline_pub, pq_pin_new)
    try:
        text = _review(proposal, policy, pq)
    except HOSTILE_INPUT_ERRORS as exc:
        finish(pq, OversightResult(False, "receipt", "rejected"))
        if isinstance(exc, ValueError):
            raise
        raise ValueError("malformed proposal") from exc
    result = finish(pq, OversightResult(True, "reviewed", "proposal within local policy"))
    if not result.ok:
        raise ValueError(f"proposal post-quantum signature rejected: {result.detail}")
    return text, result


def _review(proposal: Receipt, policy: Policy, pq: PQContext) -> str:
    if (
        not usable_did(proposal["issuer_did"])
        or not verify_receipt(proposal, pq_policy=ARP_PQ_POLICY).ok
    ):
        raise ValueError("invalid proposal signature")
    checked = pq.receipt(ROLE_PROPOSAL, proposal)
    if not checked.accepted:
        raise ValueError(f"proposal post-quantum signature rejected: {checked.detail}")
    action = proposal["action"]
    payload = action["machine_payload"]
    if (
        proposal["issuer_did"] != policy.agent
        or proposal["principal_did"] != policy.principal
        or action["category"] != "other"
        or action["outcome"] != "pending"
        or payload.get("action_type_label") != PROPOSAL_LABEL
        or payload.get("version") != VERSION
        or payload.get("policy") != policy.digest()
        or set(payload) != {"action_type_label", "version", "request", "policy"}
    ):
        raise ValueError("proposal outside local policy")
    return json.dumps(
        {
            "operation": policy.operation,
            "executor": policy.executor,
            "request": payload["request"],
            "proposal": chain_link(proposal),
        },
        indent=2,
        ensure_ascii=True,
    )


def _panel_line(checked: OversightResult) -> str:
    """The status of a panel bundle that is waiting for votes, so is not yet an
    approval: it says how many records' post-quantum signatures verified, never
    that the bundle did."""
    if checked.detail != "insufficient votes":
        return status_line(checked)
    done = sum(c.status == PQ_VERIFIED for c in checked.pq_checks)
    return (
        "awaiting more votes, not yet an approval; post-quantum signature verified on "
        f"{done} of {len(checked.pq_checks)} record(s) checked so far"
    )


def load_pq_keys(path: Path) -> PQKeyResolver:
    """A resolver from a JSON file ``{"<signer did:key>": "<multibase ML-DSA public
    key>"}``: each key is trusted only for the signer it is listed under."""
    try:
        from sm_signing import multikey_decode
    except ImportError as exc:
        raise SystemExit("--pq-keys needs the 'pq' extra: pip install 'sm-oversight[pq]'") from exc
    table: dict[str, Any] = parse_bundle(path.read_bytes())
    keys: dict[str, bytes] = {}
    for did, encoded in table.items():
        if not did_ok(did) or not isinstance(encoded, str):
            raise SystemExit(f"--pq-keys: bad entry for {did[:64]!r}")
        try:
            keys[did] = multikey_decode(encoded)[1]
        except Exception as exc:  # any decoding failure is a bad file, not a crash
            raise SystemExit(f"--pq-keys: bad key for {did}: {exc}") from None
    return issuer_key_resolver(keys)


#: Why the terminal refuses to sign under ``pq-required`` (it holds no ML-DSA key).
PQ_REQUIRED_REFUSAL = (
    "cannot complete this panel under --pq-policy pq-required: this terminal signs "
    "its decision and vote with Ed25519 only, and an executor that requires "
    "post-quantum signatures rejects a bundle containing them. Sign with a tool that "
    "holds this reviewer's ML-DSA key (sm_oversight.exact.decide / vote with "
    "pq_signer). Nothing was signed or written."
)


def main() -> None:
    """Run the owner terminal. A rejected proposal or bundle, a bad input file or
    an unusable option ends with a message and exit status 1, not a traceback."""
    try:
        _main()
    except (ValueError, KeyError, TypeError) as exc:
        raise SystemExit(f"sm-oversight owner: {exc}") from None


def _main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("proposal", type=Path)
    parser.add_argument("policy", type=Path, help="locally installed policy JSON")
    parser.add_argument("key", type=Path, help="encrypted Ed25519 private key in PEM format")
    parser.add_argument("--output", type=Path, required=True, help="new private evidence file")
    parser.add_argument("--cosign", type=Path, help="existing panel decision bundle")
    parser.add_argument(
        "--pq-policy",
        choices=PQ_POLICIES,
        default="auto",
        help=(
            "post-quantum signature policy for checking the proposal and panel bundle "
            "(default: auto). This terminal signs with Ed25519 only, so with "
            "pq-required it checks and then stops without signing: a panel bundle it "
            "completed could never pass an executor that requires post-quantum "
            "signatures"
        ),
    )
    parser.add_argument(
        "--pq-keys",
        type=Path,
        help='trusted ML-DSA keys, JSON {"<did:key>": "<multibase public key>"}',
    )
    args = parser.parse_args()
    proposal = parse_bundle(args.proposal.read_bytes())
    config = parse_bundle(args.policy.read_bytes())
    policy = Policy(**{**config, "reviewers": tuple(config["reviewers"])})
    pq_options: dict[str, Any] = {
        "pq_policy": args.pq_policy,
        "pq_key_resolver": load_pq_keys(args.pq_keys) if args.pq_keys else None,
    }
    if not sys.stdin.isatty():
        parser.error("interactive owner terminal required")
    text, reviewed = review_report(proposal, policy, **pq_options)
    print(text, file=sys.stderr)
    print("proposal: " + status_line(reviewed), file=sys.stderr)
    existing = parse_bundle(args.cosign.read_bytes()) if args.cosign else None
    choices = {"approve", "deny", "escalate", "request_changes"}
    if existing is not None:
        if existing["proposal"] != proposal:
            parser.error("panel bundle refers to a different proposal")
        checked = preflight(
            proposal,
            existing["decision"],
            existing["votes"],
            policy,
            proposal["action"]["machine_payload"]["request"],
            at=datetime.now(UTC),
            **pq_options,
        )
        print("panel bundle: " + _panel_line(checked), file=sys.stderr)
        if checked.detail != "insufficient votes":
            parser.error("expected a valid approval awaiting additional votes")
        choices = {"approve"}
    if args.pq_policy == "pq-required":
        raise SystemExit(f"sm-oversight owner: {PQ_REQUIRED_REFUSAL}")
    print("Enter a decision: " + ", ".join(sorted(choices)), file=sys.stderr)
    choice = input()
    if choice not in choices:
        raise SystemExit("Review cancelled")
    key = serialization.load_pem_private_key(
        args.key.read_bytes(), password=getpass.getpass("Owner key passphrase: ").encode()
    )
    if not isinstance(key, Ed25519PrivateKey):
        raise ValueError("expected Ed25519 owner key")
    owner = Identity.from_seed(key.private_bytes_raw())
    if owner.did not in policy.reviewers:
        raise ValueError("key is not enrolled under local policy")
    expiry = (datetime.now(UTC) + timedelta(minutes=5)).isoformat()
    decision = (
        existing["decision"]
        if existing
        else decide(owner, proposal, policy, decision=choice, expires=expiry)
    )
    votes = list(existing["votes"]) if existing else []
    if any(entry["signer"] == owner.did for entry in votes):
        parser.error("reviewer already signed this decision")
    votes.append(vote(owner, decision))
    data = json.dumps({"proposal": proposal, "decision": decision, "votes": votes})
    fd = os.open(args.output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as stream:
        stream.write(data + "\n")


if __name__ == "__main__":
    main()
