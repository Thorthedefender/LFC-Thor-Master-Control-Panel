"""Export one public test owner connection profile from locally approved fixture metadata.
No private proof file is read or included. Use only after operator approves the key.
"""
from argparse import ArgumentParser
from base64 import b64decode,b64encode
from hashlib import sha256
from ipaddress import IPv6Address,IPv6Network
from pathlib import Path
from time import time
import json
import os
import re

from cryptography import x509
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec

UUID=r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
ULA=IPv6Network("fc00::/7")


def _read(path):
    raw=path.read_bytes()
    if len(raw)>65536:raise ValueError("Local profile input too large.")
    def unique(pairs):
        result={}
        for k,v in pairs:
            if k in result:raise ValueError("Duplicate key.")
            result[k]=v
        return result
    return json.loads(raw,object_pairs_hook=unique)


def make_profile(info,inventory,cert,device,*,now=None):
    if info.get("profile")!="test" or info.get("device_proof_required") is not True or info.get("transport")!="https":
        raise ValueError("Explicit running bound test fixture metadata required.")
    host=IPv6Address(info["host"]);port=info["port"]
    if host not in ULA or type(port) is not int or not 1<=port<=65535:raise ValueError("ULA test endpoint required.")
    if any(type(v) is not str or not re.fullmatch(UUID,v) for v in (device,info["org_id"],info["event_id"])):
        raise ValueError("Invalid fixture/device ID.")
    if inventory.get("schema_version")!=1:raise ValueError("Invalid approved inventory.")
    rows=[r for r in inventory["devices"] if r.get("device_id")==device]
    if len(rows)!=1 or rows[0].get("client") not in ("windows","android"):raise ValueError("Approved device not found.")
    row=rows[0];peer=IPv6Address(row["ipv6"])
    if peer not in ULA:raise ValueError("Approved ULA peer required.")
    public=b64decode(row["spki_b64"],validate=True)
    key=serialization.load_der_public_key(public)
    if not isinstance(key,ec.EllipticCurvePublicKey) or not isinstance(key.curve,ec.SECP256R1) or key.public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)!=public:
        raise ValueError("Approved P-256 SPKI required.")
    der=cert.public_bytes(serialization.Encoding.DER)
    if host not in cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value.get_values_for_type(x509.IPAddress):
        raise ValueError("Fixture certificate SAN does not match bound IPv6.")
    when=int(time()) if now is None else now
    return {"schema_version":1,"profile":"synthetic-owner-device","origin":f"https://[{host}]:{port}",
            "org":info["org_id"],"event":info["event_id"],"device":device,"approved_ipv6":str(peer),
            "ca_b64":b64encode(der).decode("ascii"),"ca_sha256":sha256(der).hexdigest(),"spki_sha256":sha256(public).hexdigest(),
            "issued_at_epoch":when,"expires_at_epoch":when+900}


def main():
    p=ArgumentParser(description=__doc__)
    p.add_argument("--metadata",type=Path,required=True)
    p.add_argument("--inventory",type=Path,required=True)
    p.add_argument("--tls-cert",type=Path,required=True)
    p.add_argument("--device-id",required=True)
    p.add_argument("--output",type=Path,required=True)
    a=p.parse_args()
    profile=make_profile(_read(a.metadata),_read(a.inventory),x509.load_pem_x509_certificate(a.tls_cert.read_bytes()),a.device_id)
    raw=json.dumps(profile,sort_keys=True,separators=(",",":")).encode()
    fd=os.open(a.output,os.O_CREAT|os.O_EXCL|os.O_WRONLY|os.O_NOFOLLOW,0o600)
    with os.fdopen(fd,"wb") as f:f.write(raw)
    print("Public profile exported:",a.output)
    print("Verify CA SHA-256 independently:",profile["ca_sha256"])


if __name__=="__main__":main()
