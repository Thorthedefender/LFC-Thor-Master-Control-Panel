"""Exactly two bound-only bench-check commands; no legacy owner route."""
import json
import re
from importlib.resources import files
from lfc_foundation.connector.owner_requests import AuthorizedOwnerRequest
from lfc_foundation.values import decode_canonical
from .sessions import OwnerDenied
from ..level0.wake_actions import BenchCheckActions

COMMANDS = {
    "bench-check-review": {"session", "request_id"},
    "bench-check-queue": {"session", "request_id", "review_digest"},
}
SCOPES = {"bench-check-review": "owner.bench-check.read",
          "bench-check-queue": "owner.bench-check.queue"}
_ID = r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
ROUTE = re.compile(rf"/owner/v1/(windows|android)/orgs/({_ID})/events/({_ID})/devices/({_ID})/({'|'.join(COMMANDS)})")


class BoundBenchCheck:
    def __init__(self, bound, actions):
        if (type(actions) is not BenchCheckActions
                or (actions.org, actions.event) != (bound.provider.sessions.org, bound.provider.sessions.event)):
            raise ValueError("Explicit scoped test bench check required.")
        contract = json.loads(files("lfc_owner.identity").joinpath("owner-bench-check-v1.json").read_text())
        if contract != {"schema_version": 1, "profile": "test", "bound_only": True,
                        "actions_dispatch_authorized": False, "activation_authorized": False,
                        "commands": {name: {"fields": sorted(fields), "scope": SCOPES[name]}
                                     for name, fields in COMMANDS.items()}}:
            raise ValueError("Exact owner bench check contract required.")
        self.bound, self.actions = bound, actions

    def invoke(self, exact, token):
        if type(exact) is not AuthorizedOwnerRequest:
            raise OwnerDenied("Bound device proof required.")
        route = ROUTE.fullmatch(exact.request.path)
        if not route:
            raise OwnerDenied("Bench check route denied.")
        client, org, event, device, command = route.groups()
        sessions = self.bound.provider.sessions
        body = decode_canonical(exact.request.body)
        if type(body) is not dict or set(body) != COMMANDS[command]:
            raise OwnerDenied("Exact bench check fields required.")

        def authorize():
            p, row = sessions.require_bench_check(client, token, org, event, device,
                                                   body["session"], SCOPES[command])
            if p.actor_id != exact.principal.actor_id:
                raise OwnerDenied("Bound bench check actor denied.")
            if command == "bench-check-queue" and not p.step_up_fresh(int(sessions.clock()), 60):
                raise OwnerDenied("Fresh owner step-up required.")
            return p, row

        principal, session = authorize()
        if command == "bench-check-review":
            return 200, self.actions.review(principal, session, body["request_id"], authorize)
        return 200, self.actions.queue(principal, session, body["request_id"], body["review_digest"], authorize)
