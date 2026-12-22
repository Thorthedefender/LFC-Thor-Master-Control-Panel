"""Real fixture owner proof renewal only through protected local marker."""
from pathlib import Path
import json,os,subprocess,sys,tempfile,time
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def wait(predicate,seconds=5):
    deadline=time.monotonic()+seconds
    while time.monotonic()<deadline:
        if predicate():return
        time.sleep(.05)
    raise AssertionError("Local proof renewal deadline")

def run(candidate):
    with verified_foundation(candidate),tempfile.TemporaryDirectory() as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import new_id
        from lfc_owner.identity.fixture import owner_fixture
        root=Path(temp);cert=root/"cert.pem";key=root/"key.pem";proofs=root/"proofs";proofs.mkdir(mode=0o700)
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-test-refresh","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        wall=[int(time.time())]
        with owner_fixture(Config(profile="test"),TlsServerPolicy(cert,key),clock=lambda:wall[0],proof_directory=proofs) as (owner,info):
            assert info["local_proof_refresh"] is True
            old=Path(info["proof_files"]["android"]).read_text();win=Path(info["proof_files"]["windows"]).read_text();device=new_id()
            route=f"/owner/v1/android/orgs/{info['org_id']}/events/{info['event_id']}/devices/{device}/"
            assert owner.invoke(route+"enroll",old,{})[0]==200
            assert owner.invoke(route+"refresh",old,{})[0]==404
            wall[0]+=61
            assert owner.invoke(route+"enroll",old,{})[0]==403
            # A symlink or nonprivate marker does not mint a proof.
            invalid=proofs/"refresh-android"
            invalid.symlink_to(root/"cert.pem")
            time.sleep(2.25);assert Path(info["proof_files"]["android"]).read_text()==old
            invalid.unlink();invalid.write_text("");invalid.chmod(0o644)
            time.sleep(.4);assert Path(info["proof_files"]["android"]).read_text()==old
            invalid.chmod(0o600)
            wait(lambda:Path(info["proof_files"]["android"]).read_text()!=old)
            new=Path(info["proof_files"]["android"]).read_text()
            assert owner.invoke(route+"enroll",old,{})[0]==403
            assert owner.invoke(route+"enroll",new,{})[0]==200
            assert owner.invoke(route+"enroll",win,{})[0]==403
            assert Path(info["proof_files"]["windows"]).read_text()==win
            assert not invalid.exists()
        assert not list(proofs.iterdir())
        print("Local proof renewal fresh 60s step-up, stale/revoked proof, client isolation, invalid marker and no HTTP endpoint passed.")
def cli(candidate,package,jar):
    import select,ssl,urllib.request,urllib.error
    with tempfile.TemporaryDirectory(prefix="lfc-owner-manual-refresh-") as temp:
        root=Path(temp);cert=root/"cert.pem";key=root/"key.pem";proofs=root/"proofs";proofs.mkdir(mode=0o700)
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-test-refresh","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        conf=root/"config.json";conf.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        args=[sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(conf),"--test-tls-cert",str(cert),"--test-tls-key",str(key),"--test-proof-directory",str(proofs)]
        denied=subprocess.run(args+["serve"],capture_output=True,timeout=10)
        assert denied.returncode==2
        with subprocess.Popen(args+["owner-fixture"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as proc:
            try:
                assert select.select([proc.stdout],[],[],10)[0]
                info=json.loads(proc.stdout.readline());assert info["local_proof_refresh"] is True
                path=Path(info["proof_files"]["android"]);old=path.read_text()
                marker=proofs/"refresh-android";marker.touch(mode=0o600)
                wait(lambda:path.read_text()!=old)
                assert not marker.exists()
                origin=f"https://127.0.0.1:{info['port']}"
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                import uuid
                device=str(uuid.uuid4())
                req=urllib.request.Request(origin+f"/owner/v1/android/orgs/{info['org_id']}/events/{info['event_id']}/devices/{device}/enroll",data=b"{}",headers={"Authorization":"Bearer "+old,"Content-Type":"application/json"})
                try:opener.open(req,timeout=3)
                except urllib.error.HTTPError as e:assert e.code==403
                else:raise AssertionError("Old proof survived")
                subprocess.run(["java","-cp",str(jar),"lfc.owner.android.PortableMain",origin,str(cert),info["org_id"],info["event_id"],device,str(path),"workflow"],check=True,timeout=50)
            finally:proc.terminate();assert proc.wait(timeout=20)==0
        assert not list(proofs.iterdir())
        print("Actual packaged owner CLI local renewal and existing native Android7 workflow passed.")
if __name__=="__main__":
    run(Path(sys.argv[1]).absolute())
    if len(sys.argv)==4:cli(*(Path(x).absolute() for x in sys.argv[1:]))
