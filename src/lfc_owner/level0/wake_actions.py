"""Owner-scoped durable test bench wake review and queue receipt.

This owns only the local review/audit journal, never host activation. Uncertain
network outcome retains the original request ID; retry never generates a new ID.
"""
from hashlib import sha256
import json
from pathlib import Path
from time import time

from lfc_foundation.config import Config
from lfc_foundation.ecosystem.engine import protected_dir
from lfc_foundation.ecosystem.wake_server import validate_review, validate_receipt
from lfc_foundation.values import encode_canonical, parse_id

from ..identity.sessions import CLIENTS, OwnerDenied, Session
from ..targets.ledger import OperationLedger
from ..updates.wake_gateway import BenchCheckGateway


def canonical(value):
    return encode_canonical(value).decode()


class BenchCheckActions(OperationLedger):
    CAPACITY = 128

    def __init__(self, config, root, gateway, *, clock=time):
        if type(config) is not Config or config.profile != "test" or type(gateway) is not BenchCheckGateway:
            raise ValueError("Explicit test-only wake gateway required.")
        self.org, self.event, self.gateway = gateway.org, gateway.event, gateway
        super().__init__(protected_dir(Path(root).absolute()), "owner-bench-check.sqlite3", clock=clock)

    def _principal(self, principal, session):
        if (type(session) is not Session or session.client not in CLIENTS
                or (session.org, session.event) != (self.org, self.event)
                or principal.actor_id != session.actor):
            raise OwnerDenied("Bench check actor or scope denied.")

    def _ownership(self, row, principal, session):
        self._principal(principal, session)
        if (row is None or tuple(row[1:6]) !=
                (principal.actor_id, session.client, session.device, session.org, session.event)
                or row[6:8] != ("test-bench", "check-approved-ci")):
            raise OwnerDenied("Bench check review scope denied.")

    @staticmethod
    def _public(row):
        review = validate_review(json.loads(row[10]))
        receipt = None if row[12] is None else validate_receipt(json.loads(row[12]), row[0], review["manifest_sha256"])
        return {"request_id": row[0], "actor_id": row[1], "client": row[2],
                "device_id": row[3], "org_id": row[4], "event_id": row[5],
                "review_digest": row[8], "expires_at_epoch": row[9],
                "review": review, "state": row[11], "receipt": receipt,
                "activation_authorized": False, "actions_dispatch_authorized": False}

    def _unresolved_other(self, request_id):
        # A lost receipt may already have requested an accelerated check.
        # Never mint a different request around uncertainty, even cross-device
        # or after review expiry. Ordinary host cadence remains available.
        if self.db.execute(
                "SELECT 1 FROM operations WHERE id<>? AND state IN ('unknown','executing') LIMIT 1",
                (request_id,)).fetchone():
            raise OwnerDenied("An earlier bench check outcome remains unresolved.")

    def review(self, principal, session, request_id, reauthorize):
        parse_id(request_id)
        self._principal(principal, session)
        with self.lock:
            row = self._get(request_id)
            if row is not None:
                self._ownership(row, principal, session)
                return self._public(row)
            self._unresolved_other(request_id)
            if self.db.execute("SELECT count(*) FROM operations").fetchone()[0] >= self.CAPACITY:
                raise OwnerDenied("Bench check review capacity.")
            value = self.gateway.review(session)
            principal, current = reauthorize()
            self._principal(principal, current)
            if current != session:
                raise OwnerDenied("Bench check session changed.")
            now = int(self.clock())
            expiry = min(now + 60, session.expires, principal.expires_at)
            if expiry <= now:
                raise OwnerDenied("Expired bench check review.")
            digest = sha256(encode_canonical({
                "request_id": request_id, "actor": principal.actor_id, "client": session.client,
                "device": session.device, "org": session.org, "event": session.event,
                "expires": expiry, "review": value,
            })).hexdigest()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,'previewed',NULL,?)",
                    (request_id, principal.actor_id, session.client, session.device, session.org, session.event,
                     "test-bench", "check-approved-ci", digest, expiry, canonical(value), now))
                self._event(request_id, "previewed")
                self.db.execute("COMMIT")
            except BaseException:
                self.db.execute("ROLLBACK")
                raise
            return self._public(self._get(request_id))

    def queue(self, principal, session, request_id, digest, reauthorize):
        with self.lock:
            row = self._bound(principal, session, request_id, digest)
            self._ownership(row, principal, session)
            if not principal.step_up_fresh(int(self.clock()), 60):
                raise OwnerDenied("Fresh owner step-up required.")
            if row[11] == "completed":
                return self._public(row)
            if row[11] not in ("previewed", "unknown") or int(self.clock()) >= row[9]:
                raise OwnerDenied("Bench check review expired or not available.")
            self._unresolved_other(request_id)
            reviewed = validate_review(json.loads(row[10]))
            if self.gateway.review(session) != reviewed:
                raise OwnerDenied("Committed host manifest changed; review again.")
            principal, current = reauthorize()
            self._principal(principal, current)
            if current != session or not principal.step_up_fresh(int(self.clock()), 60) or int(self.clock()) >= row[9]:
                raise OwnerDenied("Fresh exact owner session required.")
            # Persist intent before the single POST. Unknown can only retry the
            # same ID and digest under the same bound owner scope and fresh proof.
            self._transition(request_id, "executing")
            try:
                receipt = self.gateway.queue(current, request_id, reviewed["manifest_sha256"])
            except Exception:
                self._transition(request_id, "unknown")
            else:
                self._transition(request_id, "completed", canonical(receipt))
            return self._public(self._get(request_id))
