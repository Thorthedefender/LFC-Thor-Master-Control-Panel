"""Actual portable Android client over TLS with simulated approved IPv6 transport peer.
Real bound owner provider; positive physical ULA and AndroidKeyStore remain pending.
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


def main(candidate,artifact,prior=None,release=None):
    with TemporaryDirectory(prefix="lfc-bound-android-") as td:
        root=Path(td);classes=root/"classes";classes.mkdir();portable=root/"portable"
        run([sys.executable,str(ROOT/"scripts/build_android.py"),"--candidate",str(candidate),
             "--provider",str(artifact),"--output-dir",str(portable),"--mode","portable"],check=True,timeout=120)
        jar=next(portable.glob("*.jar"))
        run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(jar),"-d",str(classes),
             str(ROOT/"tests/BoundOwnerAndroidProbe.java")],check=True,timeout=30)
        with verified_foundation(candidate):
            from lfc_foundation.config import Config
            from lfc_foundation.identity.owner_device import OwnerDevice
            from lfc_foundation.security import TlsServerPolicy
            from lfc_foundation.values import new_id
            from lfc_owner.identity.fixture import owner_fixture
            from lfc_owner.identity.bound_provider import BoundOwnerProvider
            from lfc_owner.device_http import BoundOwnerServer
            config=Config(profile="test");cert,key=certificate(root,"internal","127.0.0.1");tls_cert,tls_key=certificate(root,"v6","::1")
            peers={"android":"fd12::11","windows":"fd12::10"}
            keys={name:ec.generate_private_key(ec.SECP256R1()) for name in peers}
            with owner_fixture(config,TlsServerPolicy(cert,key)) as (provider,metadata):
                proofs={name:Path(file).read_text() for name,file in metadata["proof_files"].items()}
                registered=[]
                for name,private in keys.items():
                    actor=provider.sessions.validators[name].authenticate(proofs[name]).actor_id
                    registered.append(OwnerDevice(new_id(),actor,f"lfc-owner-{name}-api",peers[name],
                          private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)))
                android=registered[0];assert android.audience=="lfc-owner-android-api"
                bound=BoundOwnerProvider(config,provider,registered)
                if prior is not None and release is not None:
                    from time import time
                    from lfc_owner.identity.device_admin import DeviceAdministration
                    from lfc_owner.level0.releases import VerifiedRelease
                    from lfc_owner.level0.promotion import PromotionActions
                    newcomer_key=ec.generate_private_key(ec.SECP256R1())
                    newcomer=OwnerDevice(new_id(),android.actor_id,android.audience,"fd12::12",newcomer_key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
                    admin=DeviceAdministration(bound, root/"devices", (newcomer,))
                    old=VerifiedRelease(prior,(prior/"test-public-key.bin").read_bytes(),"linux-x86_64-cpython312",clock=time,known_good=True)
                    new=VerifiedRelease(release,(release/"test-public-key.bin").read_bytes(),"linux-x86_64-cpython312",clock=time)
                    promote=PromotionActions(config,root/"promotions",metadata["org_id"],metadata["event_id"],old,new)
                    bound.configure_level0(devices=admin,promotions=promote)
                class SimulatedPeerOnlyInTest(BoundOwnerServer):
                    def get_request(self):
                        sock,actual=super().get_request()
                        assert actual[0]=="::1"
                        return sock,(peers["android"],actual[1],0,0)
                with SimulatedPeerOnlyInTest(config,"::1",0,TlsServerPolicy(tls_cert,tls_key),bound) as srv:
                    thread=Thread(target=srv.serve_forever,daemon=True);thread.start()
                    try:
                        der=x509.load_pem_x509_certificate(tls_cert.read_bytes()).public_bytes(serialization.Encoding.DER)
                        meta={"origin":f"https://[::1]:{srv.server_port}","org":metadata["org_id"],"event":metadata["event_id"],
                              "device":android.device_id,"approved_ipv6":android.ipv6,"ca_b64":b64encode(der).decode(),
                              "ca_sha256":sha256(der).hexdigest(),"spki_sha256":android.fingerprint}
                        inputs={"config.json":json.dumps(meta).encode(),"proof.txt":proofs["android"].encode(),
                                "public.der":android.public_key_der,"test-private.der":keys["android"].private_bytes(
                                  serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())}
                        for name,raw in inputs.items():
                            fd=os.open(root/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                            with os.fdopen(fd,"wb") as f:f.write(raw)
                        run(["java","-cp",os.pathsep.join((str(classes),str(jar))),
                             "lfc.owner.android.api.BoundOwnerAndroidProbe",str(root),*(["level0"] if prior is not None else [])],check=True,timeout=30)
                    finally:srv.shutdown();thread.join(3)
    print("Actual bound provider / Android portable transport TLS and signature interoperability passed; IPv6 peer source simulated only inside isolated test.")


if __name__=="__main__":main(*(Path(p).resolve() for p in sys.argv[1:]))
