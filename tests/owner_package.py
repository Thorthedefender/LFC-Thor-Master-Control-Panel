"""Independent exact owner package staging and signature/member integrity denial."""
from pathlib import Path
import sys,tempfile,shutil
from zipfile import ZipFile
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
from test_owner_package import pack,verify,stage,NAMES
from cryptography.exceptions import InvalidSignature

def run(service,windows,android,license_file):
    with tempfile.TemporaryDirectory() as temp:
        root=Path(temp);p=root/"candidate";pack(service,windows,android,license_file,p);public=p/"test-public-key.bin"
        files=verify(p,public);assert tuple(files)==NAMES
        target=stage(p,public,root/"stage");assert all((target/n).read_bytes()==files[n] for n in NAMES)
        bad=root/"bad";shutil.copytree(p,bad);raw=(bad/"manifest.ed25519").read_bytes();(bad/"manifest.ed25519").write_bytes(bytes([raw[0]^1])+raw[1:])
        try:verify(bad,public)
        except InvalidSignature:pass
        else:raise AssertionError("Modified signature accepted")
        changed=root/"changed";shutil.copytree(p,changed)
        with ZipFile(changed/"candidate.zip","a") as z:z.writestr("unexpected.txt",b"not approved")
        try:verify(changed,public)
        except ValueError:pass
        else:raise AssertionError("Extra package member accepted")
    print("Exact signed owner service and native packages, staging, signature and member tamper tests passed. No install.")
if __name__=="__main__":run(*(Path(p).absolute() for p in sys.argv[1:5]))
