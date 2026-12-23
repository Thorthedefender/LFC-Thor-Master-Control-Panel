"""Real C++ registered-status MFA and TLS (approved peer simulated inside test only)."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from subprocess import run
import json,os,sys,time

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))

def main(candidate,artifact):
    sys.path.insert(0,str(artifact))
    from lfc_owner.bootstrap import verified_foundation
    import lfc_owner
    assert str(lfc_owner.__file__).startswith(str(artifact)+"/")
    from bound_owner_connector import certificate
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-registered-windows-") as td:
        from cryptography import x509
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.config import Config
        from lfc_foundation.ecosystem.engine import HostUpdater,TestHostRuntime
        from lfc_foundation.ecosystem.status_server import TestStatusServer
        from lfc_foundation.ecosystem.transport import FixedTlsSource
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id
        from lfc_owner.identity.registered_login import RegisteredOwnerLogin,initialize,_otp
        from lfc_owner.identity.sessions import CLIENTS
        from lfc_owner.identity.provider import OwnerIdentityProvider
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.device_http import BoundOwnerServer
        from lfc_owner.updates.gateway import UpdateStatusGateway
        root=Path(td);binary=root/"probe";native=ROOT/"native/windows"
        sources=["api/client.cpp","api/level0.cpp","api/bench_check.cpp","api/operation_journal.cpp","api/presentation.cpp","api/resource_views.cpp","api/json.cpp","api/transport_common.cpp","api/update_status.cpp","api/host_sample.cpp","connector/owner_device_proof.cpp","connector/bound_transport.cpp"]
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
        cert,key=certificate(root,"internal","127.0.0.1")
        cert6,key6=certificate(root,"v6","::1")
        host=HostUpdater(cfg,root/"host",FixedTlsSource("https://127.0.0.1:1","bench-fixture-test",TlsClientPolicy()),
                         bytes(range(32)),"bench-fixture-test","linux-x86_64-cpython312",TestHostRuntime())
        proof=SecretValue(b"synthetic-status-proof-token-1234567890")
        status=TestStatusServer(host,proof,TlsServerPolicy(cert,key),org,event,profile="test")
        st=Thread(target=status.serve_forever,daemon=True);st.start()
        updates=UpdateStatusGateway(org,event,f"https://127.0.0.1:{status.server_port}",TlsClientPolicy(ca_file=cert),lambda:proof)
        bound=BoundOwnerProvider(cfg,OwnerIdentityProvider(login.sessions,updates=updates),devices)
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
                    run([str(binary),str(root),"registered"],check=True,timeout=60)
                finally:srv.shutdown();thread.join(3)
        finally:login.close();status.shutdown();st.join(3);status.server_close()
    print("Packaged registered owner status and portable Windows client actual TLS passed; private key and approved peer synthetic only.")

if __name__=="__main__":main(*(Path(p).resolve() for p in sys.argv[1:]))
