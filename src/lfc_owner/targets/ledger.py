"""Durable preview/approval audit mechanics shared by isolated owning adapters."""
from pathlib import Path
import sqlite3
from threading import RLock
from time import time
from lfc_foundation.values import parse_id
from ..identity.sessions import OwnerDenied


class OperationLedger:
    def __init__(self,root,filename,*,clock=time):
        self.clock=clock;self.lock=RLock()
        self.db=sqlite3.connect(Path(root)/filename,check_same_thread=False,isolation_level=None)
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

    def close(self):self.db.close()
