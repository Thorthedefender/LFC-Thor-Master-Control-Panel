"""Exact portable owner Android v1/v2 profile import and no-network expiry guard."""
from argparse import ArgumentParser
from pathlib import Path
from tempfile import TemporaryDirectory
from datetime import datetime,timedelta,timezone
from ipaddress import IPv4Address
from time import time
import sys,subprocess,os
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa,ec
from cryptography.x509.oid import NameOID
ROOT=Path(__file__).resolve().parents[1]
def run(jar,foundation):
    sys.path.insert(0,str(foundation))
    from lfc_foundation.config import Config
    from lfc_foundation.ecosystem.lan_profile import issue
    from lfc_foundation.values import new_id
    when=datetime.now(timezone.utc);now=int(time());key=rsa.generate_private_key(public_exponent=65537,key_size=2048)
    name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"LFC owner test profile")])
    cert=x509.CertificateBuilder().issuer_name(name).subject_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(when-timedelta(seconds=10)).not_valid_after(when+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),critical=True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("192.168.1.25"))]),critical=False).sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    args=dict(audience="owner-android",org=new_id(),event=new_id(),device=new_id(),ports={"port_owner":17000},fixture_epoch=1800000000,issued_epoch=now,expires_epoch=now+900,certificate_der=cert,key=key)
    raw,fp=issue(Config(profile="test"),**args)
    update={"port_update":17100,"update_channel":"development-test","update_host_platform":"linux-armv7-cpython313","update_host_key_id":"1"*64,"update_manifest_sha256":"2"*64,"update_release_id":new_id(),"update_public_point":ec.generate_private_key(ec.SECP256R1()).public_key().public_bytes(serialization.Encoding.X962,serialization.PublicFormat.UncompressedPoint).hex(),"update_sequence":1}
    v2,_=issue(Config(profile="test"),**args,update=update)
    with TemporaryDirectory(prefix="lfc-owner-v2-") as temp:
        root=Path(temp);classes=root/"classes";classes.mkdir();profile=root/"profile.json"
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-cp",str(jar),"-d",str(classes),str(ROOT/"tests/OwnerBenchSessionTest.java")],check=True,timeout=40)
        for payload in (raw,v2):
            profile.write_bytes(payload)
            subprocess.run(["java","-cp",str(jar)+os.pathsep+str(classes),"lfc.owner.android.OwnerBenchSessionTest",str(profile),fp,str(now)],check=True,timeout=15)
if __name__=="__main__":
    p=ArgumentParser();p.add_argument("jar",type=Path);p.add_argument("foundation_source",type=Path);a=p.parse_args();run(a.jar.absolute(),a.foundation_source.absolute())
