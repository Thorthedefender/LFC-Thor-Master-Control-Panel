"""Bounded synthetic server status, redacted operational audit, and config preview.

No host log, arbitrary filename, raw query, privileges, or configuration mutation.
"""
from lfc_foundation.values import encode_canonical
from hashlib import sha256
from .actions import ServerActions
from .process import HEARTBEAT_MS,HEALTH_TIMEOUT_MS
from .host_sample import sample_host
from ..identity.sessions import OwnerDenied

CURRENT_CONFIG={"heartbeat_interval_ms":HEARTBEAT_MS,"health_timeout_ms":HEALTH_TIMEOUT_MS}
ALLOWED_STATES={"previewed","approved","executing","completed","failed","unknown"}

class ServerDiagnostics:
    def __init__(self,actions):
        if type(actions) is not ServerActions:raise ValueError("Registered fixture required")
        self.actions=actions

    def report(self,session,target):
        with self.actions.lock:
            child=self.actions._target(target,session.org,session.event)
            rows=self.actions.db.execute(
                "SELECT audit.state,audit.stamped FROM audit JOIN operations ON audit.op_id=operations.id "
                "WHERE operations.target=? AND operations.org=? AND operations.event=? ORDER BY audit.seq DESC LIMIT 25",
                (target,session.org,session.event)).fetchall()
            status=child.status()
            report={"target_id":target,"worker_status":status,"uptime_seconds":child.uptime(),"maintenance_status":
                    "stopped" if status=="stopped" else "unknown" if status!="running" else "not-in-maintenance",
                    "configuration":dict(CURRENT_CONFIG),"events":[{"state":state,"at_epoch":stamped}
                    for state,stamped in rows if state in ALLOWED_STATES]}
        report["host_sample"]=sample_host(child.root,session.org,session.event,clock=self.actions.clock)
        return report

    def config_preview(self,session,target,proposed):
        self.actions._target(target,session.org,session.event)
        if type(proposed) is not dict or set(proposed)!=set(CURRENT_CONFIG):
            raise OwnerDenied("Exact synthetic configuration fields required")
        interval,timeout=proposed["heartbeat_interval_ms"],proposed["health_timeout_ms"]
        if (type(interval) is not int or type(timeout) is not int or not 50<=interval<=500 or
                not max(interval*4,500)<=timeout<=5000):
            raise OwnerDenied("Configuration outside approved test bounds")
        payload={"target_id":target,"before":dict(CURRENT_CONFIG),"proposed":dict(proposed),
                 "requires_restart":proposed!=CURRENT_CONFIG,"applied":False}
        return {**payload,"digest":sha256(encode_canonical(payload)).hexdigest()}
