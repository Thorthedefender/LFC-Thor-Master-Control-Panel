"""Exact synthetic app package, expiry, drift, integrity and unknown ledger recovery."""
from pathlib import Path
from types import SimpleNamespace
import tempfile,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate),tempfile.TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.values import new_id
        from lfc_owner.targets.app_actions import ApplicationActions
        from lfc_owner.targets.application import ManagedApplication,package
        from lfc_owner.identity.sessions import OwnerDenied
        assert package("0.2.0-test",150,True)==package("0.2.0-test",150,True)
        root=Path(temp);app=ManagedApplication(root/"app")
        target,org,event,actor,device=(new_id() for _ in range(5))
        now=[1000];clock=lambda:now[0]
        owner=SimpleNamespace(actor_id=actor,expires_at=2000,step_up_fresh=lambda *a:True)
        session=SimpleNamespace(org=org,event=event,client="windows",device=device,expires=2000)
        config=Config(profile="test");targets={target:(org,event,app)}
        ledger=ApplicationActions(config,root,targets,clock=clock)
        first,second,bad=tuple(app.catalog)
        def preview(candidate):return ledger.preview(owner,session,new_id(),target,candidate)
        def approve(row):return ledger.approve(owner,session,row["operation_id"],row["digest"])
        def execute(row):return ledger.execute(owner,session,row["operation_id"],row["digest"])
        def denied(f):
            try:f()
            except OwnerDenied:pass
            else:raise AssertionError("Unexpected permission")
        try:
            p=preview(second);now[0]+=60;denied(lambda:approve(p))
            p=preview(second);approve(p);now[0]+=60;denied(lambda:execute(p))
            p=preview(second);approve(p);assert app.activate(bad)=="failed"
            assert execute(p)["state"]=="failed" and app.current==first
            p=preview(second);approve(p)
            path=app.catalog[second][1];data=path.read_bytes();path.chmod(0o600);path.write_bytes(b"tamper")
            denied(lambda:execute(p));assert app.current==first
            path.write_bytes(data);path.chmod(0o400)
            assert execute(p)["state"]=="completed" and app.current==second
            p=preview(first);approve(p);ledger._transition(p["operation_id"],"executing")
            ledger.close();ledger=ApplicationActions(config,root,targets,clock=clock)
            assert execute(p)["state"]=="unknown" and app.current==second
            rows=ledger.db.execute("SELECT state FROM audit WHERE op_id=? ORDER BY seq",(p["operation_id"],)).fetchall()
            assert rows==[("previewed",),("approved",),("executing",),("unknown",)]
        finally:ledger.close();app.close()
    print("Actual app package tamper/expiry/drift/rollback and crash-unknown audit checks passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute())
