"""Explicit preview/approve/execute ledger for registered isolated service only."""
from hashlib import sha256
from pathlib import Path
import sqlite3
from threading import RLock
from time import time
from lfc_foundation.config import Config
from lfc_foundation.values import encode_canonical,parse_id
from ..identity.sessions import OwnerDenied
from .process import ManagedProcess

ACTIONS={"start","stop","restart"}


class ServerActions:
    def __init__(self,config,root,targets,*,clock=time):
        if type(config) is not Config or config.profile!="test" or type(targets) is not dict or not 1<=len(targets)<=16:
            raise ValueError("Isolated test service actions only")
        self.targets={}
        for identifier,record in targets.items():
            parse_id(identifier)
            if type(record) is not tuple or len(record)!=3 or type(record[2]) is not ManagedProcess:raise ValueError("Unregistered managed fixture")
            self.targets[identifier]=(parse_id(record[0]),parse_id(record[1]),record[2])
        self.clock=clock;self.lock=RLock()
        self.db=sqlite3.connect(Path(root)/"owner-actions.sqlite3",check_same_thread=False,isolation_level=None)
        self.db.execute("PRAGMA journal_mode=WAL")
        self.db.execute("PRAGMA synchronous=FULL")
        self.db.execute("""CREATE TABLE IF NOT EXISTS operations(
            id TEXT PRIMARY KEY,actor TEXT NOT NULL,client TEXT NOT NULL,device TEXT NOT NULL,org TEXT NOT NULL,event TEXT NOT NULL,
            target TEXT NOT NULL,action TEXT NOT NULL,digest TEXT NOT NULL,expires INTEGER NOT NULL,before_state TEXT NOT NULL,
            state TEXT NOT NULL,after_state TEXT,updated INTEGER NOT NULL)""")
        self.db.execute("""CREATE TABLE IF NOT EXISTS audit(
            seq INTEGER PRIMARY KEY,op_id TEXT NOT NULL, state TEXT NOT NULL, stamped INTEGER NOT NULL)""")
        for (op,) in self.db.execute("SELECT id FROM operations WHERE state='executing'").fetchall():
            self._transition(op,"unknown")

    def _get(self,op):
        return self.db.execute("SELECT * FROM operations WHERE id=?",(parse_id(op),)).fetchone()

    @staticmethod
    def _view(row):
        return dict(zip(("operation_id","actor_id","client","device_id","org_id","event_id","target_id","action","digest","expires_at_epoch","before","state","after","updated"),row,strict=True))

    def _event(self,op,state):
        self.db.execute("INSERT INTO audit(op_id,state,stamped) VALUES(?,?,?)",(op,state,int(self.clock())))

    def _transition(self,op,state,after=None):
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("UPDATE operations SET state=?,after_state=?,updated=? WHERE id=?",(state,after,int(self.clock()),op))
            self._event(op,state);self.db.execute("COMMIT")
        except BaseException:self.db.execute("ROLLBACK");raise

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
            before=child.status()
            if before not in ("running","stopped"):raise OwnerDenied("Target health uncertain; do not change")
            now=int(self.clock());expiry=min(now+60,session.expires,p.expires_at)
            if expiry<=now:raise OwnerDenied("Expired preview")
            digest=sha256(encode_canonical({**context,"before":before,"expires_at_epoch":expiry})).hexdigest()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,'previewed',NULL,?)",
                    (op,p.actor_id,session.client,session.device,session.org,session.event,target,action,digest,expiry,before,now))
                self._event(op,"previewed");self.db.execute("COMMIT")
            except BaseException:self.db.execute("ROLLBACK");raise
            return self._view(self._get(op))

    def _bound(self,p,session,op,digest):
        row=self._get(op)
        if (row is None or type(digest) is not str or len(digest)!=64 or row[8]!=digest or
                tuple(row[1:6])!=(p.actor_id,session.client,session.device,session.org,session.event)):
            raise OwnerDenied("Approval scope or digest mismatch")
        return row

    def approve(self,p,session,op,digest):
        with self.lock:
            row=self._bound(p,session,op,digest)
            if row[11]=="approved":return self._view(row)
            if row[11]!="previewed" or int(self.clock())>=row[9] or not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Fresh exact owner approval required")
            self._transition(op,"approved");return self._view(self._get(op))

    def execute(self,p,session,op,digest):
        with self.lock:
            row=self._bound(p,session,op,digest)
            if row[11] in ("completed","failed","unknown"):return self._view(row)
            if row[11]!="approved" or int(self.clock())>=row[9] or not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Exact unexpired approval required")
            child=self._target(row[6],session.org,session.event)
            if child.status()!=row[10]:
                self._transition(op,"failed",child.status());return self._view(self._get(op))
            # Record executing before touching the fixture; a crash never blindly repeats.
            self._transition(op,"executing")
            try:
                result={"start":child.start,"stop":child.stop,"restart":child.restart}[row[7]]()
                expected="stopped" if row[7]=="stop" else "running"
                if result!=expected or child.status()!=expected:raise RuntimeError("Test readiness mismatch")
                self._transition(op,"completed",result)
            except Exception:
                try:
                    if row[10]=="running":child.start()
                    else:child.stop()
                    state=child.status()
                    self._transition(op,"failed" if state==row[10] else "unknown",state)
                except Exception:self._transition(op,"unknown",None)
            return self._view(self._get(op))

    def close(self):self.db.close()
