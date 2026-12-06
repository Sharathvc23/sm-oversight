"""Single-authority local reservation store. Share one database across workers."""

from __future__ import annotations

import sqlite3
from collections.abc import Callable
from contextlib import closing
from copy import deepcopy
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any

import jcs
from sm_arp import Identity, chain_link

from .exact import Policy, Receipt, _digest, check_bundle
from .pq import PQContext, PQKeyResolver
from .quorum import HOSTILE_INPUT_ERRORS
from .verify import OversightResult, finish
from .wire import validate_value

if TYPE_CHECKING:
    from sm_signing import BindingStore


class Executor:
    def __init__(
        self,
        path: str,
        policy: Policy,
        identity: Identity,
        *,
        pq_policy: str = "auto",
        pq_key_resolver: PQKeyResolver | None = None,
        pq_binding_store: BindingStore | None = None,
        pq_trust_inline_pub: bool = False,
        pq_pin_new: bool = False,
    ):
        """``pq_*`` configure the post-quantum check every :meth:`reserve` makes on
        the proposal, the decision and each vote (as ``exact.preflight``). They
        are validated here, so a bad policy fails at construction."""
        if identity.did != policy.executor:
            raise ValueError("executor credential does not match policy")
        self._pq_options: dict[str, Any] = {
            "pq_policy": pq_policy,
            "pq_key_resolver": pq_key_resolver,
            "pq_binding_store": pq_binding_store,
            "pq_trust_inline_pub": pq_trust_inline_pub,
            "pq_pin_new": pq_pin_new,
        }
        PQContext.of(**self._pq_options)
        self.path = path
        self.policy = policy
        with closing(sqlite3.connect(path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            db.execute(
                "CREATE TABLE IF NOT EXISTS uses (proposal TEXT PRIMARY KEY, "
                "decision TEXT NOT NULL, state TEXT NOT NULL, result TEXT, reserved_at TEXT)"
            )

            columns = {row[1] for row in db.execute("PRAGMA table_info(uses)")}
            if "operation" not in columns:
                db.execute("ALTER TABLE uses ADD COLUMN operation TEXT")
            if "request_digest" not in columns:
                db.execute("ALTER TABLE uses ADD COLUMN request_digest TEXT")
            if "executor" not in columns:
                db.execute("ALTER TABLE uses ADD COLUMN executor TEXT")

    def reserve(
        self, proposal: Receipt, decision: Receipt, votes: list[dict[str, Any]], outgoing: Receipt
    ) -> OversightResult:
        """Check the bundle and record the reservation, atomically.

        Returns a rejection, never raises, for hostile input. Pins from
        ``pq_pin_new`` are written last: after every check and after the
        reservation row is written inside the open transaction. A pin conflict
        rolls the row back, and a failed row write leaves no pin."""
        pq = PQContext.of(**self._pq_options)
        try:
            # Bounded before it is copied: deepcopy of hostile nesting would recurse.
            validate_value(outgoing)
            outgoing = deepcopy(outgoing)
        except HOSTILE_INPUT_ERRORS:
            return finish(pq, OversightResult(False, "evidence", "malformed or invalid evidence"))
        with closing(sqlite3.connect(self.path)) as db, db:
            db.execute("BEGIN IMMEDIATE")
            now = datetime.now(UTC)
            check = check_bundle(proposal, decision, votes, self.policy, outgoing, at=now, pq=pq)
            if not check.ok:
                return finish(pq, check)
            key = chain_link(proposal)
            existing = db.execute("SELECT state FROM uses WHERE proposal=?", (key,)).fetchone()
            if existing:
                return finish(pq, OversightResult(False, existing[0], "proposal already recorded"))
            db.execute(
                "INSERT INTO uses(proposal,decision,state,reserved_at,"
                "operation,request_digest,executor)"
                " VALUES (?,?,?,?,?,?,?)",
                (
                    key,
                    chain_link(decision),
                    "reserved",
                    now.isoformat(),
                    self.policy.operation,
                    _digest(outgoing),
                    self.policy.executor,
                ),
            )
            # Every check has accepted and the row is written (not yet committed):
            # this is where a pin from pq_pin_new is written. A pin conflict rolls
            # the row back, so it reserves nothing.
            reserved = finish(pq, OversightResult(True, "reserved", key))
            if not reserved.ok:
                db.rollback()
            return reserved

    def withdraw(self, proposal_digest: str) -> bool:
        """Privileged local owner operation. Remote callers require host authentication."""
        with closing(sqlite3.connect(self.path)) as db, db:
            cur = db.execute(
                "INSERT OR IGNORE INTO uses(proposal,decision,state) VALUES (?,'','withdrawn')",
                (proposal_digest,),
            )
            return cur.rowcount == 1

    def dispatch(
        self, key: str, operation: str, request: Receipt, send: Callable[[str, bytes, str], None]
    ) -> bool:
        """Pass the verified operation and immutable canonical bytes to the trusted adapter."""
        import hashlib

        body = bytes(jcs.canonicalize(request))
        with closing(sqlite3.connect(self.path)) as db, db:
            claimed = db.execute(
                "UPDATE uses SET state='submitted' WHERE proposal=? AND state='reserved' "
                "AND operation=? AND request_digest=? AND executor=?",
                (key, operation, hashlib.sha256(body).hexdigest(), self.policy.executor),
            )
            if not claimed.rowcount:
                return False
        # A timeout leaves submitted durable for reconciliation.
        send(operation, body, key)
        return True

    def transition(self, key: str, source: str, target: str, result: str | None = None) -> bool:
        allowed = {
            "submitted": {"succeeded", "failed", "unknown"},
            "unknown": {"succeeded", "failed"},
        }
        if target not in allowed.get(source, set()):
            raise ValueError("invalid execution transition")
        with closing(sqlite3.connect(self.path)) as db, db:
            return (
                db.execute(
                    "UPDATE uses SET state=?,result=? WHERE proposal=? AND state=?",
                    (target, result, key, source),
                ).rowcount
                == 1
            )

    def lookup(self, key: str) -> tuple[str, str | None] | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT state,result FROM uses WHERE proposal=?", (key,)).fetchone()
            return (row[0], row[1]) if row else None

    def reservation_time(self, key: str) -> datetime | None:
        with closing(sqlite3.connect(self.path)) as db:
            row = db.execute("SELECT reserved_at FROM uses WHERE proposal=?", (key,)).fetchone()
            return datetime.fromisoformat(row[0]) if row and row[0] else None
