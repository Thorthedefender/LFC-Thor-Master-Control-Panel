"""Explicit preview/approve/execute ledger for registered isolated service only."""
from hashlib import sha256
import json
from time import time
from lfc_foundation.config import Config
from lfc_foundation.values import encode_canonical,parse_id
from ..identity.sessions import OwnerDenied
from .process import ManagedProcess
from .ledger import OperationLedger

ACTIONS={"start","stop","restart"}


class ServerActions(OperationLedger):
    def __init__(self,config,root,targets,*,clock=time):
        if type(config) is not Config or config.profile!="test" or type(targets) is not dict or not 1<=len(targets)<=16:
            raise ValueError("Isolated test service actions only")
        self.targets={}
        for identifier,record in targets.items():
            parse_id(identifier)
            if type(record) is not tuple or len(record)!=3 or type(record[2]) is not ManagedProcess:raise ValueError("Unregistered managed fixture")
            self.targets[identifier]=(parse_id(record[0]),parse_id(record[1]),record[2])
        super().__init__(root,"owner-actions.sqlite3",clock=clock)

    def _view(self,row):
        value=super()._view(row);before=json.loads(value["before"]);value["before"]=before["status"];value["before_generation"]=before["generation"]
        if value["after"] is not None:
            after=json.loads(value["after"]);value["after"]=after["status"];value["after_generation"]=after["generation"]
        return value

    def _target(self,target,org,event):
        entry=self.targets.get(parse_id(target))
        if not entry or entry[:2]!=(org,event):raise OwnerDenied("Unregistered service target")
        return entry[2]

    def preview(self,p,session,op,target,action):
        parse_id(op);child=self._target(target,session.org,session.event)
        if type(action) is not str or action not in ACTIONS:raise OwnerDenied("Unknown managed action")
        context={"operation_id":op,"target_id":target,"action":action,"actor_id":p.actor_id,"client":session.client,"device_id":session.device,
                 "org_id":session.org,"event_id":session.event}
        with self.lock:
            row=self._get(op)
            if row:
                if tuple(row[1:8])!=(p.actor_id,session.client,session.device,session.org,session.event,target,action):raise OwnerDenied("Conflicting operation reuse")
                return self._view(row)
            before=child.snapshot()
            if before["status"] not in ("running","stopped"):raise OwnerDenied("Target health uncertain; do not change")
            now=int(self.clock());expiry=min(now+60,session.expires,p.expires_at)
            if expiry<=now:raise OwnerDenied("Expired preview")
            digest=sha256(encode_canonical({**context,"before":before,"expires_at_epoch":expiry})).hexdigest()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,'previewed',NULL,?)",
                    (op,p.actor_id,session.client,session.device,session.org,session.event,target,action,digest,expiry,encode_canonical(before).decode(),now))
                self._event(op,"previewed");self.db.execute("COMMIT")
            except BaseException:self.db.execute("ROLLBACK");raise
            return self._view(self._get(op))

    def execute(self,p,session,op,digest):
        with self.lock:
            row=self._bound(p,session,op,digest)
            if row[11] in ("completed","failed","unknown"):return self._view(row)
            if row[11]!="approved" or int(self.clock())>=row[9] or not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Exact unexpired approval required")
            child=self._target(row[6],session.org,session.event)
            before=json.loads(row[10])
            if child.snapshot()!=before:
                self._transition(op,"failed",encode_canonical(child.snapshot()).decode());return self._view(self._get(op))
            # Record executing before touching the fixture; a crash never blindly repeats.
            self._transition(op,"executing")
            try:
                result={"start":child.start,"stop":child.stop,"restart":child.restart}[row[7]]()
                expected="stopped" if row[7]=="stop" else "running"
                if result!=expected or child.status()!=expected:raise RuntimeError("Test readiness mismatch")
                self._transition(op,"completed",encode_canonical(child.snapshot()).decode())
            except Exception:
                try:
                    if before["status"]=="running":child.start()
                    else:child.stop()
                    state=child.status()
                    self._transition(op,"failed" if state==before["status"] else "unknown",encode_canonical(child.snapshot()).decode())
                except Exception:self._transition(op,"unknown",None)
            return self._view(self._get(op))
