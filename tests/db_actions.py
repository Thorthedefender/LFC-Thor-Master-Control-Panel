"""Actual synthetic SQLite encrypted backup, isolated restore, migration and ledger safety."""
from pathlib import Path
from types import SimpleNamespace
import tempfile,sys,os
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation


def run(candidate):
    with verified_foundation(candidate),tempfile.TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.values import new_id
        from lfc_foundation.data import Migration,MigrationRunner,DataError
        from lfc_foundation.recovery.backup import restore_snapshot
        from lfc_foundation.recovery.health import RecoveryError
        from lfc_foundation.security import SecretValue
        from lfc_owner.targets.database import RegisteredTestDatabase,PLAN
        from lfc_owner.targets.db_actions import DatabaseActions
        from lfc_owner.identity.sessions import OwnerDenied
        root=Path(temp);now=[1000];clock=lambda:now[0];db=RegisteredTestDatabase(root/"database",clock=clock)
        org,event,actor,device,target=(new_id() for _ in range(5))
        owner=SimpleNamespace(actor_id=actor,expires_at=2000,step_up_fresh=lambda *a:True)
        session=SimpleNamespace(org=org,event=event,client="windows",device=device,expires=2000)
        config=Config(profile="test");targets={target:(org,event,db)}
        ledger=DatabaseActions(config,root,targets,clock=clock)
        def preview(kind,snapshot=None):return ledger.preview(owner,session,new_id(),target,kind,snapshot)
        def approve(row):return ledger.approve(owner,session,row["operation_id"],row["digest"])
        def execute(row):return ledger.execute(owner,session,row["operation_id"],row["digest"])
        def denied(f,errors=(OwnerDenied,)):
            try:f()
            except errors:pass
            else:raise AssertionError("Unexpected success")
        try:
            initial=db.snapshot()
            # A failed additive transaction rolls back even an earlier good DDL statement.
            with db._open(db.store_root) as store:
                invalid=Migration(2,"Synthetic failure",("ALTER TABLE fixture ADD COLUMN revision INTEGER NOT NULL DEFAULT 1","ALTER TABLE fixture ADD COLUMN revision INTEGER"))
                denied(lambda:MigrationRunner(store).apply((PLAN[0],invalid)),(DataError,))
            assert db.snapshot()==initial
            p=preview("backup");now[0]+=60;denied(lambda:approve(p))
            p=preview("backup");approve(p);now[0]+=60;denied(lambda:execute(p))
            p=preview("backup");approve(p);result=execute(p);assert result["state"]=="completed"
            snap=result["after"]["backup"]["snapshot_id"];ctx,digest,path,before=db.snapshots[snap];payload=path.read_bytes()
            assert b"synthetic-only" not in payload and payload.startswith(b"LFCB1") and path.stat().st_mode&0o077==0
            denied(lambda:restore_snapshot(payload,ctx,SecretValue(os.urandom(32)),db.root/"wrong-key"),(RecoveryError,))
            damaged=payload[:-1]+bytes([payload[-1]^1])
            denied(lambda:restore_snapshot(damaged,ctx,db.key,db.root/"bad-tag"),(RecoveryError,))
            p=preview("restore",snap);approve(p);path.write_bytes(damaged)
            denied(lambda:execute(p));path.write_bytes(payload)
            assert execute(p)["after"]["restored"]==initial
            old=preview("backup");approve(old)
            p=preview("migrate",snap);approve(p);assert execute(p)["after"]["source"]["schema_version"]==2
            assert execute(old)["state"]=="failed" and db.snapshot()["schema_version"]==2
            denied(lambda:preview("migrate",snap))
            p=preview("restore",snap);approve(p);ledger._transition(p["operation_id"],"executing")
            ledger.close();ledger=DatabaseActions(config,root,targets,clock=clock)
            assert execute(p)["state"]=="unknown"
            assert db.snapshot()["schema_version"]==2
            def complete(kind,snapshot=None):
                row=preview(kind,snapshot);approve(row);out=execute(row)
                assert out["state"]=="completed" and execute(row)==out
                return out["after"]
            from lfc_owner.targets.db_lifecycle import ABSENT
            denied(lambda:preview("create"))
            p=preview("update");denied(lambda:execute(p))
            owner.step_up_fresh=lambda *a:False
            denied(lambda:approve(p));owner.step_up_fresh=lambda *a:True
            wrong=SimpleNamespace(**vars(session));wrong.device=new_id()
            denied(lambda:ledger.approve(owner,wrong,p["operation_id"],p["digest"]))
            denied(lambda:ledger.preview(owner,session,new_id(),new_id(),"update",None))
            assert complete("update")["source"]["schema_version"]==2
            denied(lambda:preview("delete",snap))
            current=complete("backup")["backup"]["snapshot_id"]
            now[0]+=301;denied(lambda:preview("reset",current))
            current=complete("backup")["backup"]["snapshot_id"]
            p=preview("reset",current);approve(p)
            complete("update")
            assert execute(p)["state"]=="failed"
            current=complete("backup")["backup"]["snapshot_id"]
            assert complete("reset",current)["source"]==initial
            # Same baseline content after reset must not make an old backup eligible.
            denied(lambda:preview("delete",snap))
            current=complete("backup")["backup"]["snapshot_id"]
            assert complete("delete",current)["source"]==ABSENT
            assert not db.store_root.exists()
            assert db.snapshot()==ABSENT and db.report()["size_bytes"]==0 and db.status()=="stopped"
            assert not db.store_root.exists()
            denied(lambda:preview("backup"));denied(lambda:preview("update"))
            assert complete("restore",current)["restored"]==initial
            assert not db.store_root.exists()
            assert complete("create")["source"]==initial
            denied(lambda:preview("delete",current))
            # Unexpected, even empty, fixture path never readopts or recreates source.
            db.store_root.rename(db.root/"test-hold")
            db.store_root.mkdir(mode=0o700)
            denied(db.snapshot,(FileNotFoundError,));assert not (db.store_root/"reg.sqlite3").exists()
            db.store_root.rmdir();(db.root/"test-hold").rename(db.store_root)
            assert db.snapshot()==initial
        finally:ledger.close()
    print("Actual synthetic fixture create/update/migrate/reset/delete, encrypted backup/isolated restore, absent no-recreation, stale/wrong target/approval/expiry/replay/unknown audit passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute())
