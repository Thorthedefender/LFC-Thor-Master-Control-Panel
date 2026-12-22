"""Deterministic expiry, state drift, rollback, crash ledger checks against a real isolated worker."""
from pathlib import Path
from types import SimpleNamespace
import tempfile
import sys
from unittest.mock import patch

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate),tempfile.TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.values import new_id
        from lfc_owner.targets.actions import ServerActions
        from lfc_owner.targets.process import ManagedProcess
        from lfc_owner.identity.sessions import OwnerDenied
        root=Path(temp)
        target,org,event,actor,device=(new_id() for _ in range(5))
        now=[1000]; clock=lambda:now[0]
        owner=SimpleNamespace(actor_id=actor,expires_at=2000,step_up_fresh=lambda *a:True)
        session=SimpleNamespace(org=org,event=event,client="windows",device=device,expires=2000)
        child=ManagedProcess(root/"child"); child.start()
        config=Config(profile="test"); targets={target:(org,event,child)}
        ledger=ServerActions(config,root,targets,clock=clock)
        def preview(action):return ledger.preview(owner,session,new_id(),target,action)
        def approve(row):return ledger.approve(owner,session,row["operation_id"],row["digest"])
        def execute(row):return ledger.execute(owner,session,row["operation_id"],row["digest"])
        def denied(f):
            try:f()
            except OwnerDenied:pass
            else:raise AssertionError("unexpected approval")
        try:
            row=preview("stop");now[0]+=60;denied(lambda:approve(row))
            row=preview("stop");approve(row);now[0]+=60;denied(lambda:execute(row))
            same_state=preview("restart");approve(same_state);initial=child.snapshot();child.restart()
            assert child.status()==initial["status"] and child.snapshot()["generation"]!=initial["generation"]
            assert execute(same_state)["state"]=="failed"
            row=preview("restart");approve(row);child.stop()
            assert execute(row)["state"]=="failed" and child.status()=="stopped"
            child.start();row=preview("restart");approve(row)
            def fail():
                child.stop()
                raise RuntimeError("synthetic interrupted restart")
            with patch.object(child,"restart",side_effect=fail):
                assert execute(row)["state"]=="failed" and child.status()=="running"
            row=preview("restart");approve(row);ledger._transition(row["operation_id"],"executing")
            ledger.close();ledger=ServerActions(config,root,targets,clock=clock)
            assert execute(row)["state"]=="unknown" and child.status()=="running"
            audit=ledger.db.execute("SELECT state FROM audit WHERE op_id=? ORDER BY seq",(row["operation_id"],)).fetchall()
            assert audit==[("previewed",),("approved",),("executing",),("unknown",)]
        finally:
            ledger.close();child.close()
    print("Expiry, state drift, actual worker rollback, durable unknown recovery and audit passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute())
