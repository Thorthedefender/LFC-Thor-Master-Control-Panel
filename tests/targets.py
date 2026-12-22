"""Real isolated TLS read-only resource/status probe and fail-closed fixed registry."""
from pathlib import Path
import sys,tempfile,subprocess
from threading import Thread

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate),tempfile.TemporaryDirectory(prefix="lfc-owner-targets-") as temp:
        from lfc_foundation.config import Config
        from lfc_foundation.values import new_id
        from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy
        from lfc_owner.targets.inventory import TargetSpec,TargetInventory
        from lfc_owner.targets.fixture import TestTargetServer
        from lfc_owner.identity.sessions import OwnerDenied
        root=Path(temp);cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-target-test","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);org,event,target=new_id(),new_id(),new_id()
        with TestTargetServer("server",root,TlsServerPolicy(cert,key)) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                origin=f"https://127.0.0.1:{server.server_port}";tls=TlsClientPolicy(ca_file=cert)
                def spec(url=origin,version="0.1.0-test",service="lfc-test-server",policy=tls):
                    return TargetSpec(target,"server","Synthetic server",service,version,org,event,url,policy)
                def tracker(s):return TargetInventory(Config(profile="test"),(s,))
                inv=tracker(spec())
                assert inv.status(org,event,target)["status"]=="ready"
                server.ready=False;assert inv.status(org,event,target)["status"]=="not-ready"
                server.ready=True
                assert tracker(spec(version="0.2.0-test")).status(org,event,target)["status"]=="incompatible"
                wrong=tracker(spec(service="wrong-test-service"));assert wrong.status(org,event,target)["status"]=="unavailable"
                untrusted=tracker(spec(policy=TlsClientPolicy()));assert untrusted.status(org,event,target)["status"]=="unavailable"
                try:spec(url="https://example.invalid:443")
                except ValueError:pass
                else:raise AssertionError("Unregistered remote origin accepted")
                try:inv.status(org,new_id(),target)
                except OwnerDenied:pass
                else:raise AssertionError("Cross-event probe")
            finally:server.shutdown();thread.join(3)
        unavailable=inv.status(org,event,target);assert unavailable["status"]=="unavailable" and "resource_sample" not in unavailable
    print("Actual test TLS target health, resource, wrong version/host/CA, scope and unavailable-without-stale-data passed.")

if __name__=="__main__":run(Path(sys.argv[1]).absolute())
