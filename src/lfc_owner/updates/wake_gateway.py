"""Separate, exact Foundation60 loopback TLS wake lane; no CI or activation."""
from hashlib import sha256
from importlib.resources import files
import json
import re
from time import time

from lfc_foundation.communication import ApiClient, HttpTransport, RetryPolicy
from lfc_foundation.ecosystem.wake_server import validate_receipt, validate_review
from lfc_foundation.security import SecretValue, TlsClientPolicy
from lfc_foundation.values import parse_id

from ..identity.sessions import OwnerDenied, Session

_CONTRACT_HASH = "7913cf60d86f099bc1e3218dba37e9c11bc71bad423e23a188c6b1afc5cfe4a0"


class BenchCheckGateway:
    def __init__(self, org, event, origin, tls, supplier, *, clock=time):
        if (type(origin) is not str or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}", origin)
                or not 1 <= int(origin.rsplit(":", 1)[1]) <= 65535
                or type(tls) is not TlsClientPolicy or not callable(supplier)):
            raise ValueError("Explicit fixed host wake origin required.")
        raw = files("lfc_owner.updates").joinpath("foundation-bench-check-v1.json").read_bytes()
        if sha256(raw).hexdigest() != _CONTRACT_HASH:
            raise ValueError("Exact host wake contract required.")
        self.schema = json.loads(raw)
        self.org, self.event = parse_id(org), parse_id(event)
        self.client = ApiClient(HttpTransport(origin, tls_policy=tls), retry=RetryPolicy(attempts=1))
        self.supplier, self.clock = supplier, clock

    def _call(self, session, operation, **kwargs):
        if type(session) is not Session or (session.org, session.event) != (self.org, self.event):
            raise OwnerDenied("Bench check event scope denied.")
        try:
            token = self.supplier()
            if type(token) is not SecretValue:
                raise ValueError("Dedicated wake service proof unavailable.")
            spec = self.schema["routes"][operation]
            path = spec["route"].format(org_id=self.org, event_id=self.event)
            envelope = self.client.request(spec["method"], path,
                authorization="Bearer " + token.reveal_text(), timeout=2, **kwargs).value
            if (type(envelope) is not dict or set(envelope) != set(self.schema["response_fields"])
                    or (envelope["org_id"], envelope["event_id"]) != (self.org, self.event)
                    or envelope["contract_version"] != self.schema["contract_version"]
                    or envelope["profile"] != "test" or envelope["operation"] != operation
                    or type(envelope["sampled_at_epoch"]) is not int
                    or not -5 <= int(self.clock()) - envelope["sampled_at_epoch"] <= 30):
                raise ValueError("Host wake response scope or freshness mismatch.")
            return envelope["value"]
        except Exception:
            raise RuntimeError("Host wake provider unavailable.") from None

    def review(self, session):
        try:
            return validate_review(self._call(session, "review"))
        except ValueError:
            raise RuntimeError("Host wake review invalid.") from None

    def queue(self, session, request_id, expected_manifest_sha256):
        try:
            value = self._call(session, "queue", payload={"request_id": parse_id(request_id),
                "expected_manifest_sha256": expected_manifest_sha256})
            return validate_receipt(value, request_id, expected_manifest_sha256)
        except ValueError:
            raise RuntimeError("Host wake receipt invalid.") from None
