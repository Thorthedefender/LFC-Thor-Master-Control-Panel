"""Actual loopback native owner fixture, scoped device and session isolation, no action authority."""
from pathlib import Path
from concurrent.futures import ThreadPoolExecutor
from time import monotonic
import json,os,select,subprocess,sys,tempfile,ssl,urllib.request,urllib.error,uuid

ROOT=Path(__file__).resolve().parents[1]
def id():return str(uuid.uuid4())
def run(candidate):
    with tempfile.TemporaryDirectory(prefix="lfc-owner-identity-") as temp:
        root=Path(temp);cert,key=root/"cert.pem",root/"key.pem";config=root/"config.json";config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-owner-native","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        env=os.environ.copy();env["PYTHONPATH"]=str(ROOT/"src");env["PYTHONDONTWRITEBYTECODE"]="1"
        subprocess.run([sys.executable,str(ROOT/"scripts/build.py"),"--output-dir",str(root/"artifact")],check=True,timeout=15)
        package=next((root/"artifact").glob("*.pyz"))
        env.pop("PYTHONPATH")
        args=[sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(config),"--test-tls-cert",str(cert),"--test-tls-key",str(key),"owner-fixture"]
        with subprocess.Popen(args,env=env,cwd=root,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as proc:
            try:
                assert select.select([proc.stdout],[],[],5)[0]
                info=json.loads(proc.stdout.readline());assert info["mode"]=="test-only" and info["host"]=="127.0.0.1"
                org,event=info["org_id"],info["event_id"];win,android=(Path(info["proof_files"][v]) for v in ("windows","android"))
                assert win.stat().st_mode&0o077==android.stat().st_mode&0o077==0
                proofs={"windows":win.read_text(),"android":android.read_text()};devices={"windows":id(),"android":id()}
                origin=f"https://127.0.0.1:{info['port']}"
                url=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                def call(client,command,body=None,proof=None,device=None,other_event=None):
                    path=f"/owner/v1/{client}/orgs/{org}/events/{other_event or event}/devices/{device or devices.get(client,devices['windows'])}/{command}"
                    request=urllib.request.Request(origin+path,data=json.dumps(body or {},sort_keys=True,separators=(",",":")).encode(),headers={"Authorization":"Bearer "+(proof or proofs.get(client,proofs["windows"])),"Content-Type":"application/json"})
                    try:
                        with url.open(request,timeout=3) as r:return r.status,json.load(r)
                    except urllib.error.HTTPError as error:return error.code,json.load(error)
                assert call("windows","session-open")[0]==403
                assert call("windows","enroll",proof=proofs["android"])[0]==403
                assert call("windows","enroll",other_event=id())[0]==403
                assert call("windows","enroll",{"role":"owner"})[0]==400
                assert call("windows","enroll")== (200,{"state":"enrolled"})
                assert call("android","enroll",device=devices["windows"])[0]==403
                assert call("android","enroll")==(200,{"state":"enrolled"})
                w=call("windows","session-open");a=call("android","session-open");assert w[0]==a[0]==200
                ws=w[1]["session"];asess=a[1]["session"]
                assert ws!=asess
                assert call("windows","session-status",{"session":asess})[0]==403
                assert call("android","session-status",{"session":ws})[0]==403
                assert call("windows","session-status",{"session":ws},device=devices["android"])[0]==403
                state=call("windows","session-status",{"session":ws});assert state[0]==200 and state[1]["owner_mfa"] and not state[1]["owner_operations_enabled"]
                assert call("windows","summary-status",{"session":ws})[0]==503
                assert call("windows","update-status",{"session":ws})[0]==503
                listing=call("windows","targets-list",{"session":ws});assert listing[0]==200
                rows=listing[1]["targets"];assert len(rows)==3 and {r["kind"] for r in rows}=={"server","application","database"}
                for target in rows:
                    assert target["status"]=="not-probed" and "origin" not in target
                    status,row=call("windows","target-status",{"session":ws,"target_id":target["target_id"]});assert status==200
                    assert row["status"]=="ready" and row["compatible"] and row["resource_sample"]["rss_kib"]>0
                    assert "origin" not in row and row["target_id"]==target["target_id"]
                assert call("windows","target-status",{"session":ws,"target_id":id()})[0]==403
                assert call("windows","target-status",{"session":ws,"target_id":rows[0]["target_id"],"origin":"https://example.invalid"})[0]==400
                assert call("android","targets-list",{"session":ws})[0]==403
                evidence=call("windows","step-up",{"session":ws});assert evidence[0]==200 and evidence[1]["state"]=="fresh" and not evidence[1]["owner_operations_enabled"]
                target=next(r["target_id"] for r in rows if r["kind"]=="server")
                other=next(r["target_id"] for r in rows if r["kind"]=="database")
                def preview(action,op=None,target_id=target):
                    return call("windows","server-preview",{"session":ws,"operation_id":op or id(),"target_id":target_id,"action":action})
                assert preview("shell")[0]==403 and preview("stop",target_id=other)[0]==403
                for action,expected,health in (("stop","stopped","not-ready"),("start","running","ready"),("restart","running","ready")):
                    code,p=preview(action);assert code==200 and p["state"]=="previewed"
                    op=p["operation_id"];payload={"session":ws,"operation_id":op,"digest":p["digest"]}
                    assert preview(action,op)[1]==p
                    assert preview("restart" if action!="restart" else "stop",op)[0]==403
                    assert call("windows","server-execute",payload)[0]==403
                    assert call("windows","server-approve",{**payload,"digest":"0"*64})[0]==403
                    assert call("android","server-approve",{**payload,"session":asess})[0]==403
                    assert call("windows","server-approve",payload)[1]["state"]=="approved"
                    code,result=call("windows","server-execute",payload)
                    assert code==200 and result["state"]=="completed" and result["after"]==expected,result
                    assert call("windows","server-execute",payload)==(200,result)
                    assert call("windows","target-status",{"session":ws,"target_id":target})[1]["status"]==health
                # Same running state, different worker generation: stale approved restart cannot repeat.
                _,p1=preview("restart");_,p2=preview("restart")
                a1={"session":ws,"operation_id":p1["operation_id"],"digest":p1["digest"]}
                a2={"session":ws,"operation_id":p2["operation_id"],"digest":p2["digest"]}
                assert p1["before_generation"]==p2["before_generation"]
                assert call("windows","server-approve",a1)[1]["state"]=="approved"
                assert call("windows","server-approve",a2)[1]["state"]=="approved"
                assert call("android","server-execute",{**a1,"session":asess})[0]==403
                with ThreadPoolExecutor(max_workers=3) as pool:
                    results=list(pool.map(lambda _:call("windows","server-execute",a1),range(3)))
                assert results[0]==results[1]==results[2] and results[0][1]["state"]=="completed"
                assert results[0][1]["after_generation"]>p1["before_generation"]
                stale=call("windows","server-execute",a2)[1]
                assert stale["state"]=="failed" and stale["after"]=="running"
                # Bounded concurrent read probes from both independent native sessions.
                begun=monotonic()
                with ThreadPoolExecutor(max_workers=4) as pool:
                    def sample(i):
                        name="windows" if i%2==0 else "android";secret=ws if name=="windows" else asess
                        return call(name,"target-status",{"session":secret,"target_id":target})
                    probes=list(pool.map(sample,range(16)))
                assert all(c==200 and row["status"]=="ready" for c,row in probes) and monotonic()-begun<15
                assert call("browser","targets-list",{"session":ws})[0]==404
                code,diag=call("windows","server-diagnostics",{"session":ws,"target_id":target})
                assert code==200 and diag["worker_status"]=="running" and 0<=diag["uptime_seconds"] and len(diag["events"])<=25
                assert all(set(e)=={"state","at_epoch"} for e in diag["events"])
                host=diag["host_sample"];assert set(host)=={"contract_version","profile","org_id","event_id","sampled_at_epoch","status","metrics"}
                assert host["profile"]=="test" and host["org_id"]==org and host["event_id"]==event and host["status"]=="ready"
                metrics=host["metrics"];assert set(metrics)=={"architecture","logical_cpus","memory_total_kib","memory_available_kib","fixture_disk_total_bytes","fixture_disk_free_bytes","os_uptime_seconds","load_1_milli","load_5_milli","load_15_milli"}
                assert metrics["architecture"] in ("x86_64","armv7l","aarch64") and 0<=metrics["memory_available_kib"]<=metrics["memory_total_kib"] and 0<=metrics["fixture_disk_free_bytes"]<=metrics["fixture_disk_total_bytes"]
                _,android_diag=call("android","server-diagnostics",{"session":asess,"target_id":target})
                assert android_diag["host_sample"]["metrics"]["architecture"]==metrics["architecture"]

                assert call("windows","server-diagnostics",{"session":ws,"target_id":other})[0]==403
                assert call("android","server-diagnostics",{"session":ws,"target_id":target})[0]==403
                payload={"session":ws,"target_id":target,"proposed":{"heartbeat_interval_ms":200,"health_timeout_ms":2000}}
                code,change=call("windows","server-config-preview",payload)
                assert code==200 and change["requires_restart"] and not change["applied"] and len(change["digest"])==64
                assert call("windows","server-config-preview",{**payload,"proposed":{"heartbeat_interval_ms":True,"health_timeout_ms":2000}})[0]==403
                assert call("windows","server-config-preview",{**payload,"proposed":{"heartbeat_interval_ms":200,"health_timeout_ms":50}})[0]==403
                assert call("windows","server-diagnostics",{"session":ws,"target_id":target})[1]["configuration"]==diag["configuration"]
                app=next(r["target_id"] for r in rows if r["kind"]=="application")
                code,report=call("windows","app-status",{"session":ws,"target_id":app})
                assert code==200 and report["current"]["version"]=="0.1.0-test" and report["health"]=="running"
                assert call("windows","app-status",{"session":ws,"target_id":target})[0]==403
                def app_preview(candidate,op=None,which=app):
                    return call("windows","app-preview",{"session":ws,"operation_id":op or id(),"target_id":which,"candidate_sha256":candidate})
                good=next(x for x in report["candidates"] if x["version"]=="0.2.0-test")
                bad=next(x for x in report["candidates"] if x["version"]=="0.3.0-test")
                assert app_preview("0"*64)[0]==403 and app_preview(good["sha256"],which=target)[0]==403
                for candidate,expected in ((good,"completed"),(bad,"failed")):
                    code,operation=app_preview(candidate["sha256"])
                    assert code==200 and operation["candidate"]==candidate and operation["requires_restart"] and operation["state"]=="previewed"
                    assert operation["before"]["health"]=="running"
                    payload={"session":ws,"operation_id":operation["operation_id"],"digest":operation["digest"]}
                    assert app_preview(candidate["sha256"],operation["operation_id"])[1]==operation
                    assert call("windows","app-execute",payload)[0]==403
                    assert call("windows","app-approve",{**payload,"digest":"1"*64})[0]==403
                    assert call("android","app-approve",{**payload,"session":asess})[0]==403
                    assert call("windows","app-approve",payload)[1]["state"]=="approved"
                    code,result=call("windows","app-execute",payload)
                    assert code==200 and result["state"]==expected and result["after"]["health"]=="running",result
                    assert result["after"]["release"]["sha256"]==good["sha256"]
                    assert call("windows","app-execute",payload)==(200,result)
                    assert call("windows","target-status",{"session":ws,"target_id":app})[1]["version"]=="0.2.0-test"
                    assert call("windows","target-status",{"session":ws,"target_id":app})[1]["status"]=="ready"
                db=other
                code,dbinfo=call("windows","db-status",{"session":ws,"target_id":db})
                assert code==200 and dbinfo["fixture"] and dbinfo["source"]["schema_version"]==1 and dbinfo["backups"]==[]
                assert call("windows","db-status",{"session":ws,"target_id":app})[0]==403
                def db_preview(kind,snapshot=None,op=None,target_id=db):
                    return call("windows","db-preview",{"session":ws,"operation_id":op or id(),"target_id":target_id,"kind":kind,"snapshot_id":snapshot})
                assert db_preview("DROP TABLE")[0]==403 and db_preview("restore",id())[0]==403
                assert db_preview("backup",target_id=app)[0]==403
                def db_run(kind,snapshot=None):
                    code,operation=db_preview(kind,snapshot)
                    assert code==200 and operation["state"]=="previewed",operation
                    payload={"session":ws,"operation_id":operation["operation_id"],"digest":operation["digest"]}
                    assert db_preview(kind,snapshot,operation["operation_id"])[1]==operation
                    assert call("windows","db-execute",payload)[0]==403
                    assert call("windows","db-approve",{**payload,"digest":"1"*64})[0]==403
                    assert call("android","db-approve",{**payload,"session":asess})[0]==403
                    assert call("windows","db-approve",payload)[1]["state"]=="approved"
                    code,result=call("windows","db-execute",payload)
                    assert code==200 and result["state"]=="completed" and not result["after"]["promotion"],result
                    assert call("windows","db-execute",payload)==(200,result)
                    return result["after"]
                backup=db_run("backup")
                snap=backup["backup"]["snapshot_id"];assert backup["source"]==dbinfo["source"] and len(backup["backup"]["sha256"])==64
                restored=db_run("restore",snap)
                assert restored["restored"]==restored["source"]==dbinfo["source"]
                migrated=db_run("migrate",snap)
                assert migrated["source"]["schema_version"]==2 and migrated["source"]["integrity"]=="verified"
                assert call("windows","target-status",{"session":ws,"target_id":db})[1]["version"]=="0.2.0-test"
                assert db_preview("migrate",snap)[0]==403
                after=db_run("restore",snap)
                assert after["restored"]==dbinfo["source"] and after["source"]==migrated["source"]
                assert call("windows","db-status",{"session":ws,"target_id":db})[1]["restore_count"]==2
                updated=db_run("update")
                assert updated["source"]["content_sha256"]!=migrated["source"]["content_sha256"]
                assert db_preview("delete",snap)[0]==403
                fresh=db_run("backup")["backup"]["snapshot_id"]
                assert db_run("reset",fresh)["source"]==dbinfo["source"]
                fresh=db_run("backup")["backup"]["snapshot_id"]
                assert db_run("delete",fresh)["source"]["integrity"]=="absent"
                absent=call("windows","db-status",{"session":ws,"target_id":db})[1]
                assert absent["size_bytes"]==0 and absent["source"]["schema_version"]==0
                assert db_preview("backup")[0]==403
                assert db_run("create")["source"]==dbinfo["source"]
                assert call("windows","execute",{"session":ws})[0]==404
                assert call("windows","revoke",{"session":ws})==(200,{"state":"revoked"})
                assert call("windows","session-status",{"session":ws})[0]==403
                assert call("windows","enroll")[0]==403
                assert call("android","session-status",{"session":asess})[0]==200
                assert call("android","session-close",{"session":asess})==(200,{"state":"closed"})
                assert call("android","session-status",{"session":asess})[0]==403
            finally:
                proc.terminate();assert proc.wait(timeout=5)==0
                assert not win.exists() and not android.exists()
        print("Actual native owner Windows/Android test fixture, isolated MFA, device/session lifecycle, scope and management denial passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute())
