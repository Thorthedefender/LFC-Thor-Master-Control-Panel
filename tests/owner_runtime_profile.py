"""Test exact owner profile consumer without private-network listener."""
from datetime import datetime,timezone,timedelta
from ipaddress import IPv4Address
from pathlib import Path
from tempfile import TemporaryDirectory
from time import time
import os,sys,subprocess
from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID
ROOT=Path(__file__).resolve().parents[1]

def run(jar,foundation_profile_source):
    sys.path.insert(0,str(foundation_profile_source))
    from lfc_foundation.ecosystem.lan_profile import issue
    from lfc_foundation.config import Config
    from lfc_foundation.values import new_id
    now=int(time());when=datetime.fromtimestamp(now,timezone.utc)
    key=rsa.generate_private_key(public_exponent=65537,key_size=2048);name=x509.Name([x509.NameAttribute(NameOID.COMMON_NAME,"Synthetic owner bench")])
    cert=x509.CertificateBuilder().issuer_name(name).subject_name(name).public_key(key.public_key()).serial_number(x509.random_serial_number()).not_valid_before(when-timedelta(seconds=5)).not_valid_after(when+timedelta(hours=1)).add_extension(x509.BasicConstraints(ca=True,path_length=0),True).add_extension(x509.SubjectAlternativeName([x509.IPAddress(IPv4Address("192.168.1.25"))]),False).sign(key,hashes.SHA256()).public_bytes(serialization.Encoding.DER)
    raw,fp=issue(Config(profile="test"),audience="owner-android",org=new_id(),event=new_id(),device=new_id(),ports={"port_owner":17000},fixture_epoch=1800000000,issued_epoch=now,expires_epoch=now+900,certificate_der=cert,key=key)
    with TemporaryDirectory(prefix="lfc-owner-runtime-profile-") as temp:
        root=Path(temp);profile=root/"profile.json";profile.write_bytes(raw);classes=root/"classes";classes.mkdir()
        subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-source","8","-target","8","-Xlint:all,-options","-Werror","-cp",str(jar),"-d",str(classes),str(ROOT/"tests/OwnerBenchSessionTest.java")],check=True,timeout=30)
        subprocess.run(["java","-cp",str(jar)+os.pathsep+str(classes),"lfc.owner.android.OwnerBenchSessionTest",str(profile),fp,str(now)],check=True,timeout=15)
if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute())
