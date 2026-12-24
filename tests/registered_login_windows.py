"""Real C++ registered-status MFA and TLS (approved peer simulated inside test only)."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from contextlib import ExitStack
from tempfile import TemporaryDirectory
from threading import Thread
from subprocess import run
import json,os,sys,time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))

def main(candidate,artifact,with_wake=False,with_diagnostics=False):
    sys.path.insert(0,str(artifact))
    from lfc_owner.bootstrap import verified_foundation
    import lfc_owner
    assert str(lfc_owner.__file__).startswith(str(artifact)+"/")
    from bound_owner_connector import certificate
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-registered-windows-") as td,ExitStack() as cleanup:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.config import Config
        from lfc_foundation.ecosystem.engine import HostUpdater,TestHostRuntime
        from lfc_foundation.ecosystem.status_server import TestStatusServer
        from lfc_foundation.ecosystem.transport import FixedTlsSource
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from lfc_owner.identity.registered_login import RegisteredOwnerLogin,initialize,_otp
        from lfc_owner.identity.sessions import CLIENTS
        from lfc_owner.identity.provider import OwnerIdentityProvider
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.device_http import BoundOwnerServer
        from lfc_owner.updates.gateway import UpdateStatusGateway
        root=Path(td);binary=root/"probe";native=ROOT/"native/windows"
        sources=["api/client.cpp","api/level0.cpp","api/bench_check.cpp","api/operation_journal.cpp","api/presentation.cpp","api/resource_views.cpp","api/json.cpp","api/transport_common.cpp","api/update_status.cpp","api/host_sample.cpp","api/report_view.cpp","api/store_inventory_view.cpp","connector/owner_device_proof.cpp","connector/bound_transport.cpp"]
        run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2",*(str(native/s) for s in sources),
             str(ROOT/"tests/bound_owner_windows_probe.cpp"),"-lcurl","-lcrypto","-o",str(binary)],check=True,timeout=180)
        cfg=Config(profile="test");actor,subject,org,event=(new_id() for _ in range(4))
        keys={name:ec.generate_private_key(ec.SECP256R1()) for name in CLIENTS}
        peers={"windows":"fd12::10","android":"fd12::11"}
        devices=tuple(OwnerDevice(new_id(),actor,CLIENTS[c],peers[c],keys[c].public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)) for c in CLIENTS)
        windows=next(d for d in devices if d.audience==CLIENTS["windows"])
        seed=SecretValue(bytes(range(32)))
        pin=initialize(root/"identity",actor,subject,org,event,devices,SecretValue(b"synthetic long owner password"),seed,confirm_test_only=True)
        login=RegisteredOwnerLogin.reopen(cfg,root/"identity",pin)
        status_root=root/"status";status_root.mkdir(mode=0o700)
        cert,key=certificate(status_root,"internal","127.0.0.1")
        cert6,key6=certificate(root,"v6","::1")
        host=HostUpdater(cfg,root/"host",FixedTlsSource("https://127.0.0.1:1","bench-fixture-test",TlsClientPolicy()),
                         bytes(range(32)),"bench-fixture-test","linux-x86_64-cpython312",TestHostRuntime())
        proof=SecretValue(b"synthetic-status-proof-token-1234567890")
        status=TestStatusServer(host,proof,TlsServerPolicy(cert,key),org,event,profile="test")
        st=Thread(target=status.serve_forever,daemon=True);st.start()
        updates=UpdateStatusGateway(org,event,f"https://127.0.0.1:{status.server_port}",TlsClientPolicy(ca_file=cert),lambda:proof)
        bound=BoundOwnerProvider(cfg,OwnerIdentityProvider(login.sessions,updates=updates),devices)
        def private(path,raw):
            with os.fdopen(os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600),"wb") as f:f.write(raw)
            return path
        if with_wake or with_diagnostics:
            sp=private(status_root/"proof.txt",proof.reveal_bytes())
            sc=private(status_root/"config.json",encode_canonical({"org_id":org,"event_id":event,
                "origin":f"https://127.0.0.1:{status.server_port}","ca_file":cert.name,"read_proof":sp.name}))
        if with_diagnostics:
            from lfc_owner.identity.registered_diagnostics import RegisteredDiagnostics
            diag_root=root/"diagnostics";diag_root.mkdir(mode=0o700)
            host_root=root/"host"
            marker=private(host_root/"host-binding.json",encode_canonical({"schema_version":1,"profile":"test",
                "host":"linux-x86_64-cpython312","host_root":str(host_root),"cache_root":str(root/"cache"),
                "runtime_root":str(root/"runtime"),"trusted_key_sha256":"a"*64,"bootstrap_manifest_sha256":"b"*64}))
            dc=private(diag_root/"config.json",encode_canonical({"schema_version":1,"profile":"test","org_id":org,"event_id":event,
                "owner_profile_sha256":pin,"status_config_sha256":sha256(sc.read_bytes()).hexdigest(),
                "status_ca_sha256":sha256(x509.load_pem_x509_certificate(cert.read_bytes()).public_bytes(serialization.Encoding.DER)).hexdigest(),
                "host_root":str(host_root),"host_binding_sha256":sha256(marker.read_bytes()).hexdigest()}))
            diag=RegisteredDiagnostics(cfg,login,dc,sha256(dc.read_bytes()).hexdigest(),sc)
            login.configure_diagnostics(diag);bound.configure_registered_diagnostics(diag)
        if with_wake:
            from lfc_foundation.ecosystem.wake_server import TestWakeControl,TestWakeServer
            from lfc_owner.identity.registered_wake import open_wake
            wake_root=root/"wake";wake_root.mkdir(mode=0o700)
            ledger=root/"ledger";ledger.mkdir(mode=0o700)
            wcert,wkey=certificate(wake_root,"wake","127.0.0.1")
            wproof=SecretValue(b"w"*48)
            wp=private(wake_root/"proof.txt",wproof.reveal_bytes())
            class Control(TestWakeControl):
                def __init__(self):self.release=new_id();self.receipts={};self.calls=[]
                def review(self):return {"manifest_sha256":"a"*64,"sequence":1,"release_id":self.release}
                def queue(self,request_id,expected_manifest_sha256):
                    assert expected_manifest_sha256=="a"*64
                    self.calls.append(request_id);now=int(time.time())
                    return self.receipts.setdefault(request_id,{"request_id":request_id,"manifest_sha256":expected_manifest_sha256,
                        "queued_at":now,"expires_at":now+1800,"claimed_at":None,"status":"queued","result":None})
            control=Control()
            relay=cleanup.enter_context(TestWakeServer(control,wproof,TlsServerPolicy(wcert,wkey),org,event,profile="test"))
            wt=Thread(target=relay.serve_forever,daemon=True);wt.start()
            cleanup.callback(lambda:(relay.shutdown(),wt.join(3)))
            wc=private(wake_root/"config.json",encode_canonical({"org_id":org,"event_id":event,"origin":f"https://127.0.0.1:{relay.server_port}","ca_file":wcert.name,"wake_proof":wp.name}))
            cert_pin=sha256(x509.load_pem_x509_certificate(wcert.read_bytes()).public_bytes(serialization.Encoding.DER)).hexdigest()
            actions=cleanup.enter_context(open_wake(cfg,login,sc,sha256(sc.read_bytes()).hexdigest(),wc,sha256(wc.read_bytes()).hexdigest(),cert_pin,ledger))
            bound.configure_bench_check(actions)
        class SimulatedPeerOnlyInTest(BoundOwnerServer):
            def get_request(self):
                sock,actual=super().get_request()
                assert actual[0]=="::1"
                return sock,(peers["windows"],actual[1],0,0)
        try:
            with SimulatedPeerOnlyInTest(cfg,"::1",0,TlsServerPolicy(cert6,key6),bound,login=login) as srv:
                thread=Thread(target=srv.serve_forever,daemon=True);thread.start()
                try:
                    der=x509.load_pem_x509_certificate(cert6.read_bytes()).public_bytes(serialization.Encoding.DER);digest=sha256(der).hexdigest()
                    profile={"schema_version":1,"profile":"registered-owner-test-device","client":"windows","origin":"https://[fd12::99]:39001",
                      "org":org,"event":event,"device":windows.device_id,"approved_ipv6":windows.ipv6,
                      "ca_b64":b64encode(der).decode(),"ca_sha256":digest,"spki_sha256":windows.fingerprint,"registered_profile_sha256":pin}
                    files={"profile.json":json.dumps(profile).encode(),"independent.txt":digest.encode(),"profile-pin.txt":pin.encode(),
                      "origin.txt":f"https://[::1]:{srv.server_port}".encode(),"otp.txt":_otp(seed.reveal_bytes(),int(time.time())//30).encode(),
                      "public.der":windows.public_key_der,"test-private.der":keys["windows"].private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())}
                    for name,raw in files.items():
                        fd=os.open(root/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                        with os.fdopen(fd,"wb") as f:f.write(raw)
                    run([str(binary),str(root),"registered-both" if with_wake and with_diagnostics else "registered-wake" if with_wake else "registered-diagnostics" if with_diagnostics else "registered"],check=True,timeout=60)
                    if with_wake:
                        assert control.calls==["44444444-4444-4444-8444-444444444444"]
                        assert actions.db.execute("SELECT count(*) FROM audit WHERE state='completed'").fetchone()==(1,)
                finally:srv.shutdown();thread.join(3)
        finally:login.close();status.shutdown();st.join(3);status.server_close()
    print("Packaged registered owner status and portable Windows client actual TLS passed; private key and approved peer synthetic only.")

if __name__=="__main__":main(*(Path(p).resolve() for p in sys.argv[1:3]),with_wake="--wake" in sys.argv[3:],with_diagnostics="--diagnostics" in sys.argv[3:])
