"""Exact source and independently packaged service, test TLS and fail-closed routes."""
from pathlib import Path
import json,os,select,shutil,ssl,subprocess,sys,tempfile,urllib.request,urllib.error
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[1]
SERVICE="LFC-Thor-Master-Control-Panel"


def exercise(command,candidate,root,env):
    config=root/"config.json";cert=root/"cert.pem";key=root/"key.pem"
    base=[*command,"--foundation-candidate",str(candidate),"--config",str(config)]
    info=json.loads(subprocess.check_output(base+["doctor"],env=env,cwd=root,timeout=10))
    assert info=={"service":SERVICE,"version":"0.1.0-dev.29","foundation_version":"0.1.0-dev.65","profile":"test",
                  "ready":True,"network_scope":"loopback-tls-only","owner_operations_enabled":False}
    denied=subprocess.run(base+["serve"],env=env,cwd=root,capture_output=True,timeout=10)
    assert denied.returncode==2 and b"OWNER_START_FAILED" in denied.stderr
    args=base+["--test-tls-cert",str(cert),"--test-tls-key",str(key),"serve"]
    with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,cwd=root,env=env) as proc:
        try:
            assert select.select([proc.stdout],[],[],5)[0]
            bound=json.loads(proc.stdout.readline())
            assert bound["host"]=="127.0.0.1" and bound["transport"]=="https"
            origin=f"https://127.0.0.1:{bound['port']}"
            trusted=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
            untrusted=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context()))
            try:untrusted.open(origin+"/healthz",timeout=3)
            except urllib.error.URLError:pass
            else:raise AssertionError("Untrusted TLS accepted")
            for path in ("/healthz","/readyz"):
                with trusted.open(origin+path,timeout=3) as response:
                    assert response.status==200 and json.load(response)==info
            for req,status in (
                (origin+"/v1/owner/targets",404),
                (origin+"/healthz?secret=probe",404),
                (urllib.request.Request(origin+"/healthz",headers={"Authorization":"Synthetic test proof"}),400),
                (urllib.request.Request(origin+"/healthz",headers={"Cookie":"synthetic=probe"}),400),
                (urllib.request.Request(origin+"/v1/owner/execute",data=b"{}"),405),
                (urllib.request.Request(origin+"/healthz",method="HEAD"),405),
            ):
                try:trusted.open(req,timeout=3)
                except urllib.error.HTTPError as error:assert error.code==status
                else:raise AssertionError("Unexpected protected surface")
        finally:
            proc.terminate();assert proc.wait(timeout=5)==0
            assert "synthetic=probe" not in proc.stderr.read()
    key.chmod(0o644)
    try:assert subprocess.run(args,env=env,cwd=root,capture_output=True,timeout=10).returncode==2
    finally:key.chmod(0o600)


def main(candidate):
    if not __debug__:raise RuntimeError("Run without optimization")
    with tempfile.TemporaryDirectory(prefix="lfc-owner-smoke-") as tmp:
        root=Path(tmp);env=os.environ.copy();env["PYTHONPATH"]=str(ROOT/"src");env["PYTHONDONTWRITEBYTECODE"]="1"
        (root/"config.json").write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
                        "-subj","/CN=lfc-owner-synthetic","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],
                       check=True,capture_output=True,timeout=20);key.chmod(0o600)
        exercise([sys.executable,"-m","lfc_owner"],candidate,root,env)
        subprocess.run([sys.executable,"-c",'''
from pathlib import Path
import sys
from lfc_owner.bootstrap import verified_foundation
with verified_foundation(Path(sys.argv[1])):
    from lfc_foundation.config import Config
    from lfc_owner.runtime import OwnerRuntime
    runtime=OwnerRuntime(Config(profile="test"))
    assert runtime.start()["ready"]
    runtime.component.contract=None
    assert runtime.report(True)[0]==503 and not runtime.report(True)[1]["ready"]
    runtime.stop()
''',str(candidate)],env=env,cwd=root,check=True,timeout=10)
        for label in ("a","b"):
            subprocess.run([sys.executable,str(ROOT/"scripts/build.py"),"--output-dir",str(root/label)],check=True,cwd=root,timeout=10)
        a=next((root/"a").glob("*.pyz"));b=next((root/"b").glob("*.pyz"));assert a.read_bytes()==b.read_bytes()
        with ZipFile(a) as archive:assert not any(n.startswith("lfc_foundation/") for n in archive.namelist())
        env.pop("PYTHONPATH")
        exercise([sys.executable,str(a)],candidate,root,env)
        bad=root/"bad";shutil.copytree(candidate,bad)
        pin=json.loads((ROOT/"src/lfc_owner/foundation-pin.json").read_text())
        pinned=next(row["name"] for row in pin["artifacts"] if row["name"].endswith(".pyz"))
        (bad/pinned).write_bytes(b"synthetic corruption")
        assert subprocess.run([sys.executable,str(a),"--foundation-candidate",str(bad),"doctor"],env=env,cwd=root,capture_output=True,timeout=10).returncode==2
        (root/"config.json").write_text('{"schema_version":1,"profile":"production","log_level":"INFO"}')
        assert subprocess.run([sys.executable,str(a),"--foundation-candidate",str(candidate),"--config",str(root/"config.json"),"doctor"],env=env,cwd=root,capture_output=True,timeout=10).returncode==2
        print("Owner source/package, deterministic artifacts, exact Foundation pin, TLS trust, readiness failure, locked management routes and production denial passed.")
    return 0


if __name__=="__main__":
    raise SystemExit(main(Path(sys.argv[1]).absolute()))
