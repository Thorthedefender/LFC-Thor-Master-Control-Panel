"""Typed exact review/approval for independent simulated production targets.

No real target, filesystem install, service restart, OS update or network access
is available. The adapter mutates only its own synthetic SQLite state and audit.
"""
from hashlib import sha256
import json
from pathlib import Path
from time import time

from lfc_foundation.config import Config
from lfc_foundation.ecosystem.engine import protected_dir
from lfc_foundation.values import encode_canonical,parse_id
from ..identity.sessions import OwnerDenied,Session,CLIENTS
from ..targets.ledger import OperationLedger
from .releases import TARGETS,VerifiedRelease,incompatible

def canonical(value):
    return encode_canonical(value).decode()

class PromotionActions(OperationLedger):
    def __init__(self,config,root,org,event,baseline,candidate,*,clock=time):
        if (type(config) is not Config or config.profile!="test" or
                type(baseline) is not VerifiedRelease or type(candidate) is not VerifiedRelease or
                not baseline.known_good or candidate.known_good or baseline.host!=candidate.host):
            raise ValueError("Isolated explicitly trusted promotion simulation required")
        self.org,self.event=parse_id(org),parse_id(event)
        self.baseline,self.candidate=baseline,candidate
        prior=baseline.read();next_release=candidate.read()
        if next_release["sequence"]<=prior["sequence"] or baseline.digest==candidate.digest:
            raise ValueError("Strictly newer candidate required")
        self.initial={k:baseline.projection(k,prior) for k in TARGETS}
        self.next={k:candidate.projection(k,next_release) for k in TARGETS}
        self.failed=set() # Explicit fixture failure injection, no remote command.
        super().__init__(protected_dir(Path(root).absolute()),"owner-promotion-simulation.sqlite3",clock=clock)
        self.db.execute("CREATE TABLE IF NOT EXISTS target_state(target TEXT PRIMARY KEY,projection TEXT NOT NULL)")
        try:
            self.db.execute("BEGIN IMMEDIATE")
            if not self.db.execute("SELECT count(*) FROM target_state").fetchone()[0]:
                self.db.executemany("INSERT INTO target_state VALUES(?,?)",((k,canonical(v)) for k,v in self.initial.items()))
            self._vector()
            self.db.execute("COMMIT")
        except BaseException:self.db.execute("ROLLBACK");self.close();raise

    def _scope(self,session):
        if type(session) is not Session or session.client not in CLIENTS or (session.org,session.event)!=(self.org,self.event):
            raise OwnerDenied("Promotion event scope denied")

    def _principal(self,p,session):
        self._scope(session)
        if p.actor_id!=session.actor:raise OwnerDenied("Promotion actor denied")

    def _vector(self):
        state={name:json.loads(value) for name,value in self.db.execute("SELECT target,projection FROM target_state")}
        if set(state)!=set(TARGETS) or any(value not in (self.initial[name],self.next[name]) for name,value in state.items()):
            raise OwnerDenied("Unrecognized simulated target state")
        return state

    def _selected(self,target,direction):
        if target not in TARGETS or direction not in ("promote","rollback"):
            raise OwnerDenied("Unknown separate target or action")
        release=self.candidate if direction=="promote" else self.baseline
        return release.projection(target,release.read())

    def _plan(self,vector,target,direction,*,selected=None):
        if selected is None:selected=self._selected(target,direction)
        if selected==vector[target]:raise OwnerDenied("Target already at selected release")
        proposed={**vector,target:selected}
        affected=incompatible(proposed)
        if target in affected:raise OwnerDenied("Target dependencies incompatible; promote prerequisite target first")
        return {"target":target,"direction":direction,"before":vector[target],"selected":selected,
                "affected_other_targets":affected,"simulation_only":True,"production_install_allowed":False}

    def listing(self,session):
        self._scope(session)
        with self.lock:
            self.candidate.read();self.baseline.read()
            vector=self._vector();broken=incompatible(vector)
            result=[]
            for target in TARGETS:
                def eligible(direction):
                    try:self._plan(vector,target,direction,selected=(self.next if direction=="promote" else self.initial)[target]);return True
                    except OwnerDenied:return False
                result.append({"target":target,"installed":vector[target],"candidate":self.next[target],"rollback":self.initial[target],
                    "compatible":target not in broken,"promote_eligible":eligible("promote"),"rollback_eligible":eligible("rollback")})
            return {"simulation_only":True,"production_install_allowed":False,"targets":result}

    def _view(self,row):
        value=super()._view(row)
        value["plan"]=json.loads(value.pop("action"))
        value["before"]=json.loads(value["before"])
        if value["after"] is not None:value["after"]=json.loads(value["after"])
        return value

    def preview(self,p,session,op,target,direction):
        parse_id(op);self._principal(p,session)
        with self.lock:
            prior=self._get(op)
            if prior:
                plan=json.loads(prior[7])
                if tuple(prior[1:7])!=(p.actor_id,session.client,session.device,session.org,session.event,target) or plan["direction"]!=direction:
                    raise OwnerDenied("Conflicting promotion operation")
                return self._view(prior)
            vector=self._vector();plan=self._plan(vector,target,direction)
            now=int(self.clock());expiry=min(now+60,session.expires,p.expires_at)
            if expiry<=now:raise OwnerDenied("Expired promotion preview")
            digest=sha256(encode_canonical({"operation":op,"actor":p.actor_id,"client":session.client,
                "device":session.device,"org":session.org,"event":session.event,"expires":expiry,"plan":plan,"vector":vector})).hexdigest()
            self.db.execute("BEGIN IMMEDIATE")
            try:
                self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,'previewed',NULL,?)",
                    (op,p.actor_id,session.client,session.device,session.org,session.event,target,canonical(plan),digest,expiry,canonical(vector),now))
                self._event(op,"previewed");self.db.execute("COMMIT")
            except BaseException:self.db.execute("ROLLBACK");raise
            return self._view(self._get(op))

    def _finish_in_transaction(self,op,state,after=None):
        self.db.execute("UPDATE operations SET state=?,after_state=?,updated=? WHERE id=?",
            (state,canonical(after) if after is not None else None,int(self.clock()),op))
        self._event(op,state)

    def approve(self,p,session,op,digest):
        self._principal(p,session)
        with self.lock:
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row=self._bound(p,session,op,digest)
                if row[11]!="approved":
                    if row[11]!="previewed" or int(self.clock())>=row[9] or not p.step_up_fresh(int(self.clock()),60):
                        raise OwnerDenied("Fresh exact owner approval required")
                    self._finish_in_transaction(op,"approved")
                result=self._view(self._get(op));self.db.execute("COMMIT")
                return result
            except BaseException:self.db.execute("ROLLBACK");raise

    def execute(self,p,session,op,digest):
        self._principal(p,session)
        with self.lock:
            # SQLite's write lock spans the exact approval/state/dependency checks
            # through selected target mutation, even across adapter instances.
            self.db.execute("BEGIN IMMEDIATE")
            try:
                row=self._bound(p,session,op,digest)
                if row[11] in ("completed","failed","unknown"):
                    result=self._view(row);self.db.execute("COMMIT");return result
                if row[11]!="approved" or int(self.clock())>=row[9] or not p.step_up_fresh(int(self.clock()),60):
                    raise OwnerDenied("Exact fresh approval required")
                target=row[6];plan=json.loads(row[7]);vector=self._vector()
                if canonical(vector)!=row[10] or self._plan(vector,target,plan["direction"])!=plan:
                    self._finish_in_transaction(op,"failed",{"reason":"state-changed","simulation_only":True})
                elif target in self.failed:
                    self._finish_in_transaction(op,"failed",{"reason":"synthetic-health-failed","previous_retained":True,"simulation_only":True})
                else:
                    self.db.execute("UPDATE target_state SET projection=? WHERE target=?",(canonical(plan["selected"]),target))
                    after={"target":target,"installed":plan["selected"],"simulation_only":True,"production_install_allowed":False}
                    self._finish_in_transaction(op,"completed",after)
                result=self._view(self._get(op));self.db.execute("COMMIT")
                return result
            except BaseException:self.db.execute("ROLLBACK");raise
