"""Typed application update preview/approval/execute, exact candidate and state binding."""
from hashlib import sha256
import json
from time import time
from lfc_foundation.config import Config
from lfc_foundation.values import encode_canonical,parse_id
from ..identity.sessions import OwnerDenied
from .application import ManagedApplication
from .ledger import OperationLedger


class ApplicationActions(OperationLedger):
    def __init__(self,config,root,targets,*,clock=time):
        if type(config) is not Config or config.profile!="test" or type(targets) is not dict or not 1<=len(targets)<=16:
            raise ValueError("Isolated test app actions only")
        self.targets={}
        for target,record in targets.items():
            parse_id(target)
            if type(record) is not tuple or len(record)!=3 or type(record[2]) is not ManagedApplication:raise ValueError("Unregistered application")
            self.targets[target]=(parse_id(record[0]),parse_id(record[1]),record[2])
        super().__init__(root,"owner-app-actions.sqlite3",clock=clock)

    def _target(self,session,target):
        record=self.targets.get(parse_id(target))
        if not record or record[:2]!=(session.org,session.event):raise OwnerDenied("Unregistered app target")
        return record[2]

    def status(self,session,target):
        with self.lock:return self._target(session,target).report()

    def _view(self,row):
        view=super()._view(row)
        view["candidate_sha256"]=view.pop("action")
        view["before"]=json.loads(view["before"])
        if view["after"] is not None:view["after"]=json.loads(view["after"])
        return view

    def preview(self,p,session,op,target,candidate):
        parse_id(op)
        with self.lock:
            app=self._target(session,target)
            selected=app.describe(candidate)
            prior=self._get(op)
            if prior:
                if tuple(prior[1:8])!=(p.actor_id,session.client,session.device,session.org,session.event,target,candidate):raise OwnerDenied("Conflicting operation")
                return {**self._view(prior),"candidate":selected,"requires_restart":True}
            before=app.snapshot()
            if before["health"]!="running" or before["release"]["sha256"]==candidate:raise OwnerDenied("No ready update")
            now=int(self.clock());expiry=min(now+60,session.expires,p.expires_at)
            if expiry<=now:raise OwnerDenied("Expired preview")
            digest=sha256(encode_canonical({"operation_id":op,"actor_id":p.actor_id,"client":session.client,"device_id":session.device,
                "org_id":session.org,"event_id":session.event,"target_id":target,"candidate":selected,"requires_restart":True,"before":before,"expires_at_epoch":expiry})).hexdigest()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,'previewed',NULL,?)",
                    (op,p.actor_id,session.client,session.device,session.org,session.event,target,candidate,digest,expiry,encode_canonical(before).decode(),now))
                self._event(op,"previewed");self.db.execute("COMMIT")
            except BaseException:self.db.execute("ROLLBACK");raise
            return {**self._view(self._get(op)),"candidate":selected,"requires_restart":True}

    def execute(self,p,session,op,digest):
        with self.lock:
            row=self._bound(p,session,op,digest)
            if row[11] in ("completed","failed","unknown"):return self._view(row)
            if row[11]!="approved" or int(self.clock())>=row[9] or not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Exact unexpired approval required")
            app=self._target(session,row[6])
            if encode_canonical(app.snapshot()).decode()!=row[10]:
                self._transition(op,"failed",encode_canonical(app.snapshot()).decode());return self._view(self._get(op))
            # Verify immutable local bytes again before recording execution.
            app.describe(row[7]);self._transition(op,"executing")
            try:
                state=app.activate(row[7])
                self._transition(op,state,encode_canonical(app.snapshot()).decode())
            except Exception:self._transition(op,"unknown")
            return self._view(self._get(op))
