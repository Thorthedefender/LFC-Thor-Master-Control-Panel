from pathlib import Path
from datetime import datetime,timezone,timedelta
from base64 import b64encode
from ipaddress import IPv6Address
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
import sys
from uuid import uuid4

sys.path.insert(0,str(Path(__file__).resolve().parents[1]/"scripts"))
from export_bound_profile import make_profile

key=ec.generate_private_key(ec.SECP256R1())
now=datetime.now(timezone.utc)
name=x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME,"LFC synthetic ULA")])
cert=(x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number())
      .not_valid_before(now-timedelta(minutes=1)).not_valid_after(now+timedelta(minutes=30))
      .add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv6Address("fd12::99"))]),critical=False).sign(key,hashes.SHA256()))
device=str(uuid4())
info={"host":"fd12::99","port":8765,"org_id":str(uuid4()),"event_id":str(uuid4()),"profile":"test","transport":"https",
      "device_proof_required":True,"proof_files":{"android":"/must/not/read"}}
inventory={"schema_version":1,"devices":[{"client":"android","device_id":device,"ipv6":"fd12::10","spki_b64":b64encode(key.public_key().public_bytes(
    serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode()}]}
p=make_profile(info,inventory,cert,device,now=1000)
assert p["origin"]=="https://[fd12::99]:8765" and p["approved_ipv6"]=="fd12::10" and p["expires_at_epoch"]==1900
assert "proof_files" not in p and "private" not in p
try:make_profile({**info,"host":"fd12::98"},inventory,cert,device,now=1000)
except ValueError:pass
else:raise AssertionError("Wrong SAN accepted")
print("Public export uses current local bound fixture metadata and approved key; no proof file read.")
