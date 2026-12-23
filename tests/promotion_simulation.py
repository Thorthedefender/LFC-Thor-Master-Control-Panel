"""Actual signed local releases and isolated native owner proof; no real deployment."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from tempfile import TemporaryDirectory
from time import time
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate,baseline_release,baseline_key,new_release,new_key):
    with verified_foundation(candidate), TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import new_id
        from lfc_owner.identity.fixture import owner_fixture
        from lfc_owner.identity.sessions import OwnerDenied
        from lfc_owner.level0.releases import VerifiedRelease,TARGETS
        from lfc_owner.level0.promotion import PromotionActions
        root=Path(temp);cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
            "-subj","/CN=lfc-local-promotion-simulation","-addext","subjectAltName=IP:127.0.0.1",
            "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);config=Config(profile="test")
        old=VerifiedRelease(baseline_release,baseline_key.read_bytes(),"linux-x86_64-cpython312",clock=time,known_good=True)
        new=VerifiedRelease(new_release,new_key.read_bytes(),"linux-x86_64-cpython312",clock=time)
        with owner_fixture(config,TlsServerPolicy(cert,key)) as (provider,metadata):
            sessions=provider.sessions;org,event=metadata["org_id"],metadata["event_id"]
            credentials={}
            for client in ("windows","android"):
                token=Path(metadata["proof_files"][client]).read_text().strip();device=new_id()
                sessions.enroll(client,token,org,event,device)
                secret=sessions.open(client,token,org,event,device)["session"]
                credentials[client]=(client,token,org,event,device,secret)
            def owner(client="windows",scope="owner.app.status"):
                return sessions.require_app_action(*credentials[client],scope)
            ledger=PromotionActions(config,root/"state",org,event,old,new)
            def snapshot(client="windows"):
                return {row["target"]:row for row in ledger.listing(owner(client)[1])["targets"]}
            def denied(fn):
                try:fn()
                except OwnerDenied:return
                raise AssertionError("Forbidden simulation allowed")
            def preview(target,direction="promote",client="windows"):
                return ledger.preview(*owner(client,"owner.app.preview"),new_id(),target,direction)
            def approve(plan,client="windows"):
                return ledger.approve(*owner(client,"owner.app.approve"),plan["operation_id"],plan["digest"])
            def execute(plan,client="windows"):
                return ledger.execute(*owner(client,"owner.app.execute"),plan["operation_id"],plan["digest"])
            try:
                initial=snapshot()
                assert set(initial)==set(TARGETS)
                assert initial["main-server"]["promote_eligible"] and not initial["website"]["promote_eligible"]
                assert all(v["rollback"]==v["installed"] and v["rollback"]!=v["candidate"] for v in initial.values())
                denied(lambda:preview("all"));denied(lambda:preview("website"))
                main=preview("main-server")
                assert set(main["plan"]["affected_other_targets"])=={"website","staff-windows","ordinary-android"}
                denied(lambda:execute(main));denied(lambda:approve(main,"android"))
                approve(main)
                result=execute(main);assert result["state"]=="completed" and result["after"]["production_install_allowed"] is False
                assert execute(main)==result
                after=snapshot()
                assert after["main-server"]["installed"]!=initial["main-server"]["installed"]
                for target in ("website","staff-windows","ordinary-android"):assert after[target]["installed"]==initial[target]["installed"]
                denied(lambda:preview("ordinary-android"))
                stale=preview("staff-windows");approve(stale)
                site=preview("website",client="android");approve(site,"android");assert execute(site,"android")["state"]=="completed"
                assert execute(stale)["state"]=="failed"
                win=preview("staff-windows");approve(win);ledger.failed.add("staff-windows")
                assert execute(win)["state"]=="failed" and snapshot()["staff-windows"]["installed"]==initial["staff-windows"]["installed"]
                ledger.failed.clear()
                win=preview("staff-windows");approve(win);assert execute(win)["state"]=="completed"
                android=preview("ordinary-android",client="android");approve(android,"android")
                assert execute(android,"android")["state"]=="completed"
                current=snapshot();assert all(v["compatible"] and not v["promote_eligible"] for v in current.values())
                assert all(v["rollback"]==initial[t]["installed"] and v["rollback"]!=v["installed"] for t,v in current.items())
                rollback=preview("main-server","rollback");assert rollback["plan"]["selected"]==current["main-server"]["rollback"];approve(rollback);assert execute(rollback)["state"]=="completed"
                restored=snapshot()
                assert restored["main-server"]["installed"]==initial["main-server"]["installed"]
                assert all(restored[k]["installed"]==current[k]["installed"] for k in ("website","staff-windows","ordinary-android"))
            finally:ledger.close()
            # Separate adapter instances sharing SQLite must not both complete
            # operations approved against one exact installed vector.
            a=PromotionActions(config,root/"concurrent",org,event,old,new)
            b=PromotionActions(config,root/"concurrent",org,event,old,new)
            try:
                def approved(adapter,target):
                    row=adapter.preview(*owner("windows","owner.app.preview"),new_id(),target,"promote")
                    adapter.approve(*owner("windows","owner.app.approve"),row["operation_id"],row["digest"])
                    return row
                def finish(adapter,row):
                    return adapter.execute(*owner("windows","owner.app.execute"),row["operation_id"],row["digest"])
                assert finish(a,approved(a,"main-server"))["state"]=="completed"
                x,y=approved(a,"website"),approved(b,"staff-windows")
                with ThreadPoolExecutor(max_workers=2) as pool:
                    rx=pool.submit(finish,a,x);ry=pool.submit(finish,b,y)
                    assert sorted([rx.result()["state"],ry.result()["state"]])==["completed","failed"]
            finally:b.close();a.close()
    print("Actual signed local releases: four independent owner-approved simulated promotions, prerequisite denial, cross-client approval denial, state drift, retained-on-failure, exact replay and selected rollback passed.")

if __name__=="__main__":run(*(Path(p).resolve() for p in sys.argv[1:6]))
