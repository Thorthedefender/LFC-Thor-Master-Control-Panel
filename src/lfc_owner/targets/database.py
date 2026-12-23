"""Owning synthetic SQLite adapter, using Foundation migrations and encrypted recovery.

The registered fixture is not an actual Registration service or a real database.
No external location, SQL, connection string, key, export or overwrite is accepted.
"""
from datetime import datetime,timezone
from . import db_lifecycle as lifecycle
from hashlib import sha256
from pathlib import Path
from threading import RLock
from time import time
import os

from lfc_foundation.data import LocalStore,StoreConfig,Migration,MigrationRunner
from lfc_foundation.recovery.backup import BackupContext,encrypt_snapshot,write_encrypted,restore_snapshot
from lfc_foundation.recovery.health import schema_digest,store_health
from lfc_foundation.security import SecretValue
from lfc_foundation.values import encode_canonical,format_timestamp,parse_id
from ..identity.sessions import OwnerDenied

OWNER="LFC-Reg-System"
PLAN=(Migration(1,"Synthetic fixture records",("CREATE TABLE fixture(id INTEGER PRIMARY KEY, value TEXT NOT NULL)",)),
      Migration(2,"Add synthetic revision",("ALTER TABLE fixture ADD COLUMN revision INTEGER NOT NULL DEFAULT 1",)))
MAX_BACKUPS=16


class RegisteredTestDatabase:
    def __init__(self,root,*,clock=time):
        self.root=Path(root);self.root.mkdir(mode=0o700)
        self.store_root=self.root/"source";self.clock=clock;self.lock=RLock()
        self.key=SecretValue(os.urandom(32));self.snapshots={};self.restores={}
        self.expected={};self.generation=0;self.snapshot_generations={}
        # Independently create exact known fixture schemas from the fixed plan.
        with self._open(self.root/"schema-template") as template:
            for version in (1,2):
                MigrationRunner(template).apply(PLAN[:version])
                self.expected[version]=schema_digest(template.connection)
        self._seed(self.store_root)
        self.snapshot()

    def _seed(self,path):
        if os.path.lexists(path):raise OwnerDenied("Fixture staging path already exists")
        with self._open(path) as store:
            MigrationRunner(store).apply(PLAN[:1])
            with store.transaction() as conn:
                conn.execute("INSERT INTO fixture(id,value) VALUES(1,?)",(lifecycle.BASELINE,))
            return self._inspect(store)

    def _open(self,path):
        return LocalStore(StoreConfig(path,OWNER,"test"))

    @staticmethod
    def _content(store,version):
        query="SELECT id,value FROM fixture ORDER BY id" if version==1 else "SELECT id,value,revision FROM fixture ORDER BY id"
        rows=store.connection.execute(query).fetchall()
        if len(rows)!=1 or rows[0][0]!=1 or rows[0][1] not in (lifecycle.BASELINE,lifecycle.UPDATED) or (
                version==2 and (type(rows[0][2]) is not int or not 1<=rows[0][2]<=1000000)):
            raise OwnerDenied("Unknown synthetic fixture contents")
        return sha256(encode_canonical([list(r) for r in rows])).hexdigest()

    def _inspect(self,store):
        history=store.connection.execute("SELECT number,checksum FROM lfc_schema_migrations ORDER BY number").fetchall()
        version=len(history)
        if version not in self.expected or history!=[(m.number,m.checksum()) for m in PLAN[:version]]:
            raise OwnerDenied("Unknown synthetic schema history")
        schema=self.expected[version]
        if not store_health(store,schema)["ready"]:raise OwnerDenied("Synthetic store not ready")
        return {"schema_version":version,"schema_sha256":schema,"content_sha256":self._content(store,version),"integrity":"verified"}

    def snapshot(self):
        with self.lock:
            if not lifecycle.exists(self.root,self.store_root):return dict(lifecycle.ABSENT)
            with self._open(self.store_root) as store:return self._inspect(store)

    def status(self):
        try:return "stopped" if self.snapshot()==lifecycle.ABSENT else "running"
        except Exception:return "unhealthy"

    def version(self):
        try:return f"0.{self.snapshot()['schema_version']}.0-test"
        except Exception:return "unknown"

    def report(self):
        with self.lock:
            state=self.snapshot()
            size=0 if state==lifecycle.ABSENT else lifecycle.protected(self.store_root/lifecycle.DATABASE).st_size
            return {"owner":OWNER,"engine":"sqlite","fixture":True,"source":state,"size_bytes":size,
                    "backups":[self._metadata(i) for i in self.snapshots],"restore_count":len(self.restores)}

    def _metadata(self,identifier):
        ctx,digest,path,state=self.snapshots[parse_id(identifier)]
        return {"snapshot_id":ctx.snapshot_id,"created_at":ctx.created_at,"sha256":digest,
                "schema_version":state["schema_version"],"schema_sha256":ctx.schema_sha256,"size_bytes":path.stat().st_size}

    def _read_backup(self,identifier):
        record=self.snapshots.get(parse_id(identifier))
        if record is None:raise OwnerDenied("Unknown synthetic snapshot")
        ctx,digest,path,state=record
        lifecycle.protected(self.root,directory=True)
        if lifecycle.protected(path).st_size>16*1024*1024+33:raise OwnerDenied("Snapshot size/path invalid")
        payload=path.read_bytes()
        if sha256(payload).hexdigest()!=digest:raise OwnerDenied("Snapshot bytes changed")
        return ctx,payload,state

    def plan(self,kind,snapshot_id):
        with self.lock:
            current=self.snapshot()
            if kind=="create" and snapshot_id is None and current==lifecycle.ABSENT:
                return {"kind":kind,"snapshot_id":None,"snapshot_sha256":None,"migration":None,"generation":self.generation}
            if kind=="update" and snapshot_id is None and current!=lifecycle.ABSENT:
                return {"kind":kind,"snapshot_id":None,"snapshot_sha256":None,"migration":None,"generation":self.generation}
            if kind=="backup" and snapshot_id is None and current!=lifecycle.ABSENT:
                if len(self.snapshots)>=MAX_BACKUPS:raise OwnerDenied("Fixture backup limit")
                return {"kind":kind,"snapshot_id":None,"snapshot_sha256":None,"migration":None,"generation":self.generation}
            if kind in ("restore","migrate","reset","delete") and type(snapshot_id) is str:
                ctx,payload,state=self._read_backup(snapshot_id)
                if kind=="migrate" and (current["schema_version"]!=1 or state!=current or self.snapshot_generations[snapshot_id]!=self.generation):raise OwnerDenied("Exact current pre-migration backup required")
                if kind in ("reset","delete") and (current==lifecycle.ABSENT or current!=state or
                        self.snapshot_generations[snapshot_id]!=self.generation or not 0<=self.clock()-datetime.fromisoformat(ctx.created_at.replace("Z","+00:00")).timestamp()<=lifecycle.BACKUP_MAX_AGE):
                    raise OwnerDenied("Fresh exact current fixture backup required")
                if kind=="restore" and len(self.restores)>=MAX_BACKUPS:raise OwnerDenied("Fixture restore limit")
                return {"kind":kind,"snapshot_id":snapshot_id,"snapshot_sha256":sha256(payload).hexdigest(),
                        "generation":self.generation,"migration":{"from":1,"to":2,"checksum":PLAN[1].checksum(),"result_schema_sha256":self.expected[2]} if kind=="migrate" else None}
            raise OwnerDenied("Unknown database operation")

    def execute(self,op,plan):
        parse_id(op)
        with self.lock:
            if self.plan(plan["kind"],plan["snapshot_id"])!=plan:raise OwnerDenied("Operation changed")
            before=self.snapshot()
            kind=plan["kind"]
            if kind in ("create","update","migrate","reset","delete"):self.generation+=1
            if kind=="create":
                staged=self.root/("create-"+op)
                expected=self._seed(staged)
                lifecycle.install(self.root,staged,self.store_root,replacing=False)
                if self.snapshot()!=expected:raise RuntimeError("Fixture create verification failed")
                return {"source":expected,"promotion":False}
            if kind=="update":
                with self._open(self.store_root) as store:
                    with store.transaction() as conn:
                        conn.execute("UPDATE fixture SET value=CASE value WHEN ? THEN ? ELSE ? END WHERE id=1",
                                     (lifecycle.BASELINE,lifecycle.UPDATED,lifecycle.BASELINE))
                        if before["schema_version"]==2:conn.execute("UPDATE fixture SET revision=revision+1 WHERE id=1 AND revision<1000000")
                after=self.snapshot()
                if after==before:raise RuntimeError("Fixture update verification failed")
                return {"source":after,"promotion":False}
            if kind=="backup":
                stamped=format_timestamp(datetime.fromtimestamp(int(self.clock()),timezone.utc))
                ctx=BackupContext(OWNER,op,stamped,"0.1.0-dev."+str(before["schema_version"]),before["schema_sha256"])
                with self._open(self.store_root) as store:payload=encrypt_snapshot(store,ctx,self.key)
                path=self.root/(op+".lfcb");write_encrypted(path,payload)
                self.snapshots[op]=(ctx,sha256(payload).hexdigest(),path,before)
                self.snapshot_generations[op]=self.generation
                return {"source":self.snapshot(),"backup":self._metadata(op),"promotion":False}
            ctx,payload,state=self._read_backup(plan["snapshot_id"])
            if plan["kind"]=="restore":
                destination=self.root/("restore-"+op)
                result=restore_snapshot(payload,ctx,self.key,destination)
                with self._open(destination) as restored:actual=self._inspect(restored)
                if actual!=state or self.snapshot()!=before or not result["ready"]:raise RuntimeError("Isolated restore verification failed")
                self.restores[op]=actual
                return {"source":before,"restored":actual,"snapshot_id":ctx.snapshot_id,"promotion":False}
            if kind in ("reset","delete"):
                destination=self.root/("verified-backup-"+op)
                result=restore_snapshot(payload,ctx,self.key,destination)
                with self._open(destination) as restored:actual=self._inspect(restored)
                if actual!=state or self.snapshot()!=before or not result["ready"]:
                    raise RuntimeError("Fresh fixture backup verification failed")
                if kind=="reset":
                    staged=self.root/("reset-"+op)
                    expected=self._seed(staged)
                    lifecycle.install(self.root,staged,self.store_root,replacing=True)
                else:
                    lifecycle.quarantine(self.root,self.store_root,self.root/("deleted-"+op))
                    expected=lifecycle.ABSENT
                if self.snapshot()!=expected:raise RuntimeError("Fixture lifecycle verification failed")
                return {"source":self.snapshot(),"recovery_snapshot_id":ctx.snapshot_id,"promotion":False}
            # Migration is explicitly additive and checksummed in owning fixture.
            with self._open(self.store_root) as store:MigrationRunner(store).apply(PLAN)
            after=self.snapshot()
            if after["schema_version"]!=2:raise RuntimeError("Migration verification failed")
            return {"source":after,"pre_migration_snapshot_id":ctx.snapshot_id,"promotion":False}
