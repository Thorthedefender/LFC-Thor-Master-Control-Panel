"""Actual portable Windows C++ client over TLS with simulated approved IPv6 transport peer.
Real bound owner provider; positive physical ULA and Windows CNG/DPAPI remain pending.
"""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from threading import Thread
import json
import os
import sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"tests"))
from lfc_owner.bootstrap import verified_foundation
from bound_owner_connector import certificate


def main(candidate):
    with TemporaryDirectory(prefix="lfc-bound-windows-check-") as td:
        root=Path(td);binary=root/"bound-owner-probe"
        native=ROOT/"native/windows"
        sources=["api/client.cpp","api/level0.cpp","api/bench_check.cpp","api/operation_journal.cpp","api/presentation.cpp","api/resource_views.cpp","api/json.cpp","api/transport_common.cpp","api/update_status.cpp","api/host_sample.cpp","api/report_view.cpp","api/store_inventory_view.cpp","connector/owner_device_proof.cpp","connector/bound_transport.cpp"]
        run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2",*(str(native/s) for s in sources),str(ROOT/"tests/bound_owner_windows_probe.cpp"),"-lcurl","-lcrypto","-o",str(binary)],check=True,timeout=120)
        with verified_foundation(candidate):
            from lfc_foundation.config import Config
            from lfc_foundation.identity.owner_device import OwnerDevice
            from lfc_foundation.security import TlsServerPolicy
            from lfc_foundation.values import new_id
            from lfc_owner.identity.fixture import owner_fixture
            from lfc_owner.identity.bound_provider import BoundOwnerProvider
            from lfc_owner.device_http import BoundOwnerServer
            config=Config(profile="test");cert,key=certificate(root,"internal","127.0.0.1");tls_cert,tls_key=certificate(root,"v6","::1")
            peers={"windows":"fd12::10","android":"fd12::11"}
            keys={name:ec.generate_private_key(ec.SECP256R1()) for name in peers}
            with owner_fixture(config,TlsServerPolicy(cert,key)) as (provider,metadata):
                proofs={name:Path(file).read_text() for name,file in metadata["proof_files"].items()}
                registered=[]
                for name,private in keys.items():
                    actor=provider.sessions.validators[name].authenticate(proofs[name]).actor_id
                    registered.append(OwnerDevice(new_id(),actor,f"lfc-owner-{name}-api",peers[name],
                          private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)))
                windows=registered[0];assert windows.audience=="lfc-owner-windows-api"
                bound=BoundOwnerProvider(config,provider,registered)
                from time import time
                from lfc_foundation.ecosystem.wake_server import TestWakeServer,TestWakeControl
                from lfc_foundation.security import SecretValue,TlsClientPolicy
                from lfc_owner.level0.wake_actions import BenchCheckActions
                from lfc_owner.updates.wake_gateway import BenchCheckGateway
                class Wake(TestWakeControl):
                    def __init__(self):self.release=new_id();self.calls=[];self.receipts={}
                    def review(self):return {"manifest_sha256":"a"*64,"release_id":self.release,"sequence":1}
                    def queue(self,request_id,expected):
                        assert expected=="a"*64
                        self.calls.append(request_id)
                        if request_id not in self.receipts:
                            now=int(time());self.receipts[request_id]={"request_id":request_id,"manifest_sha256":expected,"queued_at":now,"expires_at":now+1800,"claimed_at":None,"status":"queued","result":None}
                            raise RuntimeError("Lost reply after queue")
                        return self.receipts[request_id]
                wake=Wake();dedicated=SecretValue(b"w"*48)
                wake_server=TestWakeServer(wake,dedicated,TlsServerPolicy(cert,key),metadata["org_id"],metadata["event_id"],profile="test")
                wake_thread=Thread(target=wake_server.serve_forever,daemon=True);wake_thread.start()
                gateway=BenchCheckGateway(metadata["org_id"],metadata["event_id"],f"https://127.0.0.1:{wake_server.server_port}",TlsClientPolicy(ca_file=cert),lambda:dedicated)
                actions=BenchCheckActions(config,root/"wake",gateway)
                bound.configure_bench_check(actions)
                class SimulatedPeerOnlyInTest(BoundOwnerServer):
                    def get_request(self):
                        sock,actual=super().get_request()
                        assert actual[0]=="::1"
                        return sock,(peers["windows"],actual[1],0,0)
                with SimulatedPeerOnlyInTest(config,"::1",0,TlsServerPolicy(tls_cert,tls_key),bound) as srv:
                    thread=Thread(target=srv.serve_forever,daemon=True);thread.start()
                    try:
                        der=x509.load_pem_x509_certificate(tls_cert.read_bytes()).public_bytes(serialization.Encoding.DER)
                        meta={"schema_version":1,"profile":"synthetic-owner-device","issued_at_epoch":int(time()),"expires_at_epoch":int(time())+899,"origin":f"https://[::1]:{srv.server_port}","org":metadata["org_id"],"event":metadata["event_id"],
                              "device":windows.device_id,"approved_ipv6":windows.ipv6,"ca_b64":b64encode(der).decode(),
                              "ca_sha256":sha256(der).hexdigest(),"spki_sha256":windows.fingerprint}
                        inputs={"profile.json":json.dumps(meta).encode(),"independent.txt":sha256(der).hexdigest().encode(),"proof.txt":proofs["windows"].encode(),
                                "public.der":windows.public_key_der,"test-private.der":keys["windows"].private_bytes(
                                  serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())}
                        for name,raw in inputs.items():
                            fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                            with os.fdopen(fd,"wb") as f:f.write(raw)
                        run([str(binary),str(root),"bench-check"],check=True,timeout=60)
                    finally:
                        srv.shutdown();thread.join(3);wake_server.shutdown();wake_thread.join(3);wake_server.server_close();actions.close()
                assert len(wake.calls)==2 and wake.calls[0]==wake.calls[1]
    print("Actual Windows bench check uses one durable request across lost reply, recovery and terminal replay; IPv6 source simulated only inside isolated test.")


if __name__=="__main__":main(*(Path(p).resolve() for p in sys.argv[1:]))
