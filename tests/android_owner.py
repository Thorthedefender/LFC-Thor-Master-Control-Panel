"""Exact Java/TLS owner Android workflow, deterministic default and explicit fixture APK."""
from pathlib import Path
from zipfile import ZipFile
import json,select,subprocess,sys,tempfile,uuid
ROOT=Path(__file__).resolve().parents[1]

def run(candidate,provider,sdk):
    with tempfile.TemporaryDirectory(prefix="lfc-owner-android-") as temp:
        work=Path(temp);cert,key=work/"cert.pem",work/"key.pem";config=work/"config.json";config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-test-owner-android","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        base=[sys.executable,str(ROOT/"scripts/build_android.py"),"--candidate",str(candidate),"--provider",str(provider)]
        def build(label,mode,fixture=None):
            dest=work/label
            cmd=[*base,"--output-dir",str(dest),"--mode",mode]
            if mode=="apk":cmd+=["--sdk",str(sdk)]
            if fixture:cmd+=["--test-fixture",str(fixture)]
            subprocess.run(cmd,check=True,timeout=120)
            return next(dest.iterdir())
        jar=build("portable","portable");assert jar.read_bytes()==build("portable2","portable").read_bytes()
        classes=work/"recovery-classes";classes.mkdir()
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-cp",str(jar),"-d",str(classes),str(ROOT/"tests/OwnerRecoveryTest.java")],check=True,timeout=40)
        apk=build("apk","apk");assert apk.read_bytes()==build("apk2","apk").read_bytes()
        args=[sys.executable,str(provider),"--foundation-candidate",str(candidate),"--config",str(config),"--test-tls-cert",str(cert),"--test-tls-key",str(key),"owner-fixture"]
        with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,cwd=work) as proc:
            try:
                assert select.select([proc.stdout],[],[],10)[0]
                info=json.loads(proc.stdout.readline());origin=f"https://127.0.0.1:{info['port']}"
                def call(proof,mode,certificate=cert):
                    return subprocess.run(["java","-cp",str(jar),"lfc.owner.android.PortableMain",origin,str(certificate),info["org_id"],info["event_id"],str(uuid.uuid4()),info["proof_files"][proof],mode],capture_output=True,text=True,timeout=45)
                denied=call("windows","deny");assert denied.returncode==2,denied
                other=work/"other.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(work/"other-key.pem"),"-out",str(other),"-days","1","-subj","/CN=lfc-untrusted","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                assert call("android","deny",other).returncode==2
                allowed=call("android","workflow");assert allowed.returncode==0,allowed
                print(allowed.stdout.strip())
                recovery=subprocess.run(["java","-cp",str(jar)+":"+str(classes),"lfc.owner.android.OwnerRecoveryTest",origin,str(cert),info["org_id"],info["event_id"],str(uuid.uuid4()),info["proof_files"]["android"],str(work)],capture_output=True,text=True,timeout=45)
                assert recovery.returncode==0,recovery
                print(recovery.stdout.strip())
                fixture=work/"fixture.json";fixture.write_text(json.dumps({"origin":origin,"org_id":info["org_id"],"event_id":info["event_id"],"test_ca_file":str(cert)}))
                protected=build("fixture","apk",fixture)
                assert protected.read_bytes()==build("fixture2","apk",fixture).read_bytes() and apk.read_bytes()!=protected.read_bytes()
                with ZipFile(protected) as z:
                    dex=z.read("classes.dex")
                    for path in info["proof_files"].values():assert Path(path).read_bytes() not in dex
                    assert b"lfc/owner/android" in dex and b"AndroidKeyStore" in dex
                for path in (apk,protected):
                    report=subprocess.check_output([str(sdk/"build-tools/35.0.0/aapt2"),"dump","badging",str(path)],text=True)
                    assert "package: name='lfc.owner.android'" in report and "minSdkVersion:'26'" in report and "targetSdkVersion:'35'" in report
                    assert "uses-permission: name='android.permission.INTERNET'" in report
                fixture.write_text(json.dumps({"origin":origin,"org_id":info["org_id"],"event_id":info["event_id"],"test_ca_file":str(key)}))
                denial=subprocess.run([*base,"--output-dir",str(work/"bad"),"--mode","apk","--sdk",str(sdk),"--test-fixture",str(fixture)],capture_output=True,timeout=20)
                assert denial.returncode!=0
            finally:proc.terminate();assert proc.wait(timeout=10)==0
    print("Exact Java TLS native-owner workflow, wrong Windows proof/untrusted CA, reproducible distinct Android APK and public-only config passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute(),Path(sys.argv[3]).absolute())
