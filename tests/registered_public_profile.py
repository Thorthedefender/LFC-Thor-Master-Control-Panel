"""Actual packaged public registered profile export; no secret/DB access."""
from pathlib import Path
from tempfile import TemporaryDirectory
from hashlib import sha256
from base64 import b64decode
import json,ssl,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation
from bound_owner_connector import certificate


def run(candidate,package):
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-owner-public-export-") as td:
        from cryptography.hazmat.primitives import serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.values import new_id,encode_canonical
        from lfc_owner.identity.registered_login import profile_bytes
        from lfc_owner.identity.sessions import CLIENTS
        root=Path(td);identity=root/"public-source";identity.mkdir(mode=0o700)
        actor,subject,org,event=(new_id() for i in range(4))
        rows={}
        for index,client in enumerate(CLIENTS):
            key=ec.generate_private_key(ec.SECP256R1())
            row=OwnerDevice(new_id(),actor,CLIENTS[client],f"fd12::{10+index}",key.public_key().public_bytes(
                serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
            rows[client]=row
        raw=profile_bytes(actor,subject,org,event,tuple(rows.values()))
        public=identity/"profile.json";public.write_bytes(raw);public.chmod(0o600)
        # No MFA secret file, password database or server private key supplied to export.
        cert,key=certificate(root,"owner","fd12::99")
        config=root/"test.json";config.write_bytes(encode_canonical({"schema_version":1,"profile":"test","log_level":"INFO"}))
        cert_sha=sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
        pin=sha256(raw).hexdigest();output=root/"public-output"
        command=[sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(config),"--port","39001",
                 "--test-device-bind-ipv6","fd12::99","--test-device-tls-cert",str(cert),
                 "--registered-profile-root",str(identity),"--registered-profile-sha256",pin,
                 "--registered-tls-cert-sha256",cert_sha,"--registered-public-output",str(output),"owner-registered-export"]
        def denied(flag,value):
            changed=command.copy();changed[changed.index(flag)+1]=value
            result=subprocess.run(changed,capture_output=True,timeout=15)
            assert result.returncode==2 and not output.exists()
        denied("--registered-profile-sha256","0"*64)
        denied("--registered-tls-cert-sha256","0"*64)
        denied("--test-device-bind-ipv6","fd12::98")
        key.unlink() # disposable test key only; export must not need it.
        result=json.loads(subprocess.run(command,check=True,capture_output=True,text=True,timeout=15).stdout)
        assert result["records"]==2 and not result["production_authorized"]
        assert len(list(output.iterdir()))==2
        for client,row in rows.items():
            path=output/f"owner-{client}-{row.device_id}.json"
            value=json.loads(path.read_text())
            assert set(value)=={"schema_version","profile","client","origin","org","event","device","approved_ipv6","ca_b64","ca_sha256","spki_sha256","registered_profile_sha256"}
            assert value["profile"]=="registered-owner-test-device" and value["client"]==client
            assert value["device"]==row.device_id and value["approved_ipv6"]==row.ipv6 and value["spki_sha256"]==row.fingerprint
            assert value["registered_profile_sha256"]==pin and value["ca_sha256"]==cert_sha
            assert sha256(b64decode(value["ca_b64"])).hexdigest()==cert_sha
            assert value["origin"]=="https://[fd12::99]:39001" and (value["org"],value["event"])==(org,event)
            assert actor not in path.read_text() and subject not in path.read_text()
        before={p:p.read_bytes() for p in output.iterdir()}
        assert subprocess.run(command,capture_output=True,timeout=15).returncode==2
        assert before=={p:p.read_bytes() for p in output.iterdir()} and list(identity.iterdir())==[public] and public.read_bytes()==raw
        print("Actual packaged stable public registered profiles for Windows/Android exported, exact ULA/cert/key and profile pin, no secret access, repeat/tamper denied.")


if __name__=="__main__":run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve())
