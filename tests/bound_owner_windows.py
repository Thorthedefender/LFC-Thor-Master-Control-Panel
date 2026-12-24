"""Actual portable C++ bound device transport; actual TLS on loopback, positive peer simulation."""
from base64 import b64encode
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from subprocess import run
from threading import Thread
from time import time
import json,os,sys
from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
sys.path.insert(0,str(ROOT/"tests"))
from lfc_owner.bootstrap import verified_foundation
from bound_owner_connector import certificate


def main(candidate,release_args=()):
    with TemporaryDirectory(prefix="lfc-bound-windows-") as td:
        root=Path(td);binary=root/"bound-owner-probe"
        native=ROOT/"native/windows"
        sources=["api/client.cpp","api/level0.cpp","api/bench_check.cpp","api/operation_journal.cpp","api/presentation.cpp","api/resource_views.cpp","api/json.cpp","api/transport_common.cpp","api/update_status.cpp","api/host_sample.cpp","api/report_view.cpp","api/store_inventory_view.cpp","connector/owner_device_proof.cpp","connector/bound_transport.cpp"]
        run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2",*(str(native/s) for s in sources),
             str(ROOT/"tests/bound_owner_windows_probe.cpp"),"-lcurl","-lcrypto","-o",str(binary)],check=True,timeout=120)
        with verified_foundation(candidate):
            from lfc_foundation.config import Config
            from lfc_foundation.identity.owner_device import OwnerDevice
            from lfc_foundation.security import TlsServerPolicy
            from lfc_foundation.values import new_id
            from lfc_owner.identity.fixture import owner_fixture
            from lfc_owner.identity.bound_provider import BoundOwnerProvider
            from lfc_owner.identity.device_admin import DeviceAdministration
            from lfc_owner.device_http import BoundOwnerServer
            config=Config(profile="test");cert,key=certificate(root,"internal","127.0.0.1");cert6,key6=certificate(root,"v6","::1")
            peers={"windows":"fd12::10","android":"fd12::11"}
            keys={name:ec.generate_private_key(ec.SECP256R1()) for name in peers}
            with owner_fixture(config,TlsServerPolicy(cert,key)) as (provider,meta):
                proofs={name:Path(file).read_text() for name,file in meta["proof_files"].items()};devices=[]
                for name,private in keys.items():
                    actor=provider.sessions.validators[name].authenticate(proofs[name]).actor_id
                    devices.append(OwnerDevice(new_id(),actor,f"lfc-owner-{name}-api",peers[name],
                       private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)))
                windows=devices[0];bound=BoundOwnerProvider(config,provider,devices)
                new_key=ec.generate_private_key(ec.SECP256R1())
                candidate_device=OwnerDevice(new_id(),windows.actor_id,windows.audience,"fd12::12",new_key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
                admin=DeviceAdministration(bound,root/"device-admin",(candidate_device,))
                promotions=None
                if release_args:
                    from lfc_owner.level0.releases import VerifiedRelease
                    from lfc_owner.level0.promotion import PromotionActions
                    previous,previous_key,current,current_key=map(Path,release_args)
                    baseline=VerifiedRelease(previous,previous_key.read_bytes(),"linux-x86_64-cpython312",clock=time,known_good=True)
                    new=VerifiedRelease(current,current_key.read_bytes(),"linux-x86_64-cpython312",clock=time)
                    promotions=PromotionActions(config,root/"promotions",meta["org_id"],meta["event_id"],baseline,new)
                bound.configure_level0(devices=admin,promotions=promotions)
                class SimulatedPeerOnlyInTest(BoundOwnerServer):
                    def get_request(self):
                        sock,actual=super().get_request()
                        assert actual[0]=="::1"
                        return sock,(peers["windows"],actual[1],0,0)
                with SimulatedPeerOnlyInTest(config,"::1",0,TlsServerPolicy(cert6,key6),bound) as srv:
                    thread=Thread(target=srv.serve_forever,daemon=True);thread.start()
                    try:
                        der=x509.load_pem_x509_certificate(cert6.read_bytes()).public_bytes(serialization.Encoding.DER);digest=sha256(der).hexdigest()
                        profile={"schema_version":1,"profile":"synthetic-owner-device","origin":f"https://[::1]:{srv.server_port}",
                          "org":meta["org_id"],"event":meta["event_id"],"device":windows.device_id,"approved_ipv6":windows.ipv6,
                          "ca_b64":b64encode(der).decode(),"ca_sha256":digest,"spki_sha256":windows.fingerprint,
                          "issued_at_epoch":int(time()),"expires_at_epoch":int(time())+899}
                        files={"profile.json":json.dumps(profile).encode(),"independent.txt":digest.encode(),"proof.txt":proofs["windows"].encode(),
                          "public.der":windows.public_key_der,"test-private.der":keys["windows"].private_bytes(
                              serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())}
                        for name,raw in files.items():
                            fd=os.open(root/name,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
                            with os.fdopen(fd,"wb") as f:f.write(raw)
                        run([str(binary),str(root),*(["promotion"] if promotions else [])],check=True,timeout=60)
                    finally:
                        srv.shutdown();thread.join(3);admin.close()
                        if promotions:promotions.close()
    print("Real C++ TLS and synthetic owning proof boundary passed; ULA source simulated only inside test.")


if __name__=="__main__":main(Path(sys.argv[1]).resolve(),sys.argv[2:])
