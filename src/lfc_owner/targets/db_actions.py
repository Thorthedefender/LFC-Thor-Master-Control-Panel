"""Scoped typed preview/approval/execution for the registered synthetic database only."""
from hashlib import sha256
from time import time
import json
from lfc_foundation.config import Config
from lfc_foundation.values import encode_canonical,parse_id
from ..identity.sessions import OwnerDenied
from .database import RegisteredTestDatabase
from .ledger import OperationLedger


class DatabaseActions(OperationLedger):
    def __init__(self,config,root,targets,*,clock=time):
        if type(config) is not Config or config.profile!="test" or type(targets) is not dict or not 1<=len(targets)<=16:raise ValueError("Isolated test database actions only")
        self.targets={}
        for target,record in targets.items():
            parse_id(target)
            if type(record) is not tuple or len(record)!=3 or type(record[2]) is not RegisteredTestDatabase:raise ValueError("Unregistered synthetic database")
            self.targets[target]=(parse_id(record[0]),parse_id(record[1]),record[2])
        super().__init__(root,"owner-db-actions.sqlite3",clock=clock)

    def _target(self,session,target):
        entry=self.targets.get(parse_id(target))
        if not entry or entry[:2]!=(session.org,session.event):raise OwnerDenied("Unregistered database target")
        return entry[2]

    def status(self,session,target):
        with self.lock:return self._target(session,target).report()

    def _view(self,row):
        value=super()._view(row);value["plan"]=json.loads(value.pop("action"));value["before"]=json.loads(value["before"])
        if value["after"] is not None:value["after"]=json.loads(value["after"])
        return value

    def preview(self,p,session,op,target,kind,snapshot_id):
        parse_id(op)
        with self.lock:
            db=self._target(session,target)
            prior=self._get(op)
            if prior:
                plan=json.loads(prior[7])
                if tuple(prior[1:7])!=(p.actor_id,session.client,session.device,session.org,session.event,target) or (plan["kind"],plan["snapshot_id"])!=(kind,snapshot_id):raise OwnerDenied("Conflicting operation reuse")
                return self._view(prior)
            before=db.snapshot();plan=db.plan(kind,snapshot_id)
            now=int(self.clock());expiry=min(now+60,session.expires,p.expires_at)
            if expiry<=now:raise OwnerDenied("Expired preview")
            digest=sha256(encode_canonical({"operation_id":op,"actor":p.actor_id,"client":session.client,"device":session.device,
                "org":session.org,"event":session.event,"target":target,"plan":plan,"before":before,"expires":expiry})).hexdigest()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,'previewed',NULL,?)",(op,p.actor_id,session.client,session.device,session.org,session.event,target,encode_canonical(plan).decode(),digest,expiry,encode_canonical(before).decode(),now))
                self._event(op,"previewed");self.db.execute("COMMIT")
            except BaseException:self.db.execute("ROLLBACK");raise
            return self._view(self._get(op))

    def execute(self,p,session,op,digest):
        with self.lock:
            row=self._bound(p,session,op,digest)
            if row[11] in ("completed","failed","unknown"):return self._view(row)
            if row[11]!="approved" or int(self.clock())>=row[9] or not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Exact unexpired approval required")
            db=self._target(session,row[6]);plan=json.loads(row[7])
            if encode_canonical(db.snapshot()).decode()!=row[10]:
                self._transition(op,"failed",encode_canonical({"source":db.snapshot(),"promotion":False}).decode());return self._view(self._get(op))
            if db.plan(plan["kind"],plan["snapshot_id"])!=plan:raise OwnerDenied("Plan changed")
            self._transition(op,"executing")
            try:
                result=db.execute(op,plan)
                self._transition(op,"completed",encode_canonical(result).decode())
            except Exception:
                # A started operation with partial/unknown outcome is never silently retried.
                self._transition(op,"unknown")
            return self._view(self._get(op))
