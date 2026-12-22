"""Actual portable C++ owner client against exact packaged native-owner HTTPS fixture."""
from pathlib import Path
import json,select,subprocess,sys,tempfile,uuid
ROOT=Path(__file__).resolve().parents[1]

def run(candidate,provider):
    with tempfile.TemporaryDirectory(prefix="lfc-owner-win-") as tmp:
        work=Path(tmp);cert,key=work/"cert.pem",work/"key.pem";config=work/"config.json";config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-test-windows","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        subprocess.run([sys.executable,str(ROOT/"scripts/build_windows.py"),"--candidate",str(candidate),"--provider",str(provider),"--output-dir",str(work/"bin"),"--mode","portable"],check=True,timeout=120)
        binary=next((work/"bin").iterdir())
        args=[sys.executable,str(provider),"--foundation-candidate",str(candidate),"--config",str(config),"--test-tls-cert",str(cert),"--test-tls-key",str(key),"owner-fixture"]
        with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,cwd=work) as proc:
            try:
                assert select.select([proc.stdout],[],[],10)[0]
                info=json.loads(proc.stdout.readline());base=[str(binary),f"https://127.0.0.1:{info['port']}",str(cert),info["org_id"],info["event_id"]]
                def call(proof,mode,cert_override=None):
                    values=base.copy()
                    if cert_override:values[2]=str(cert_override)
                    return subprocess.run([*values,str(uuid.uuid4()),info["proof_files"][proof],mode],timeout=45,capture_output=True,text=True)
                denied=call("android","deny");assert denied.returncode==2,denied
                bad=work/"bad.pem"
                subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(work/"bad-key.pem"),"-out",str(bad),"-days","1","-subj","/CN=lfc-untrusted","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
                assert call("windows","deny",bad).returncode==2
                allowed=call("windows","workflow");assert allowed.returncode==0,allowed
                print(allowed.stdout.strip())
                recovered=call("windows","recovery");assert recovered.returncode==0,recovered
                print(recovered.stdout.strip())
            finally:proc.terminate();assert proc.wait(timeout=10)==0
    print("Owner client wrong audience and wrong CA denied; all typed C++ workflows passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute())
