"""Exact owner service + standalone native client TEST ZIP and signed external manifest."""
from argparse import ArgumentParser
from hashlib import sha256
from io import BytesIO
from pathlib import Path
from zipfile import ZipFile,ZipInfo,ZIP_STORED
import json,os,stat,tempfile
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey,Ed25519PublicKey

ROOT=Path(__file__).resolve().parents[1]
DOMAIN=b"LFC-Owner/test-package/v1\0"
MAX=32*1024*1024
PIN=json.loads((ROOT/"config/test-package-pin.json").read_text())
LANES=("service","windows","android")
NAMES=tuple(PIN[l]["name"] for l in LANES)+("TEST-README.txt","LLVM-LICENSE.txt")
README=b"LFC Thor Master Control Panel TEST ONLY. Separate owner Windows and Android clients, isolated control service. Native builds are unsigned; no official installation privilege. Verify signed test metadata and independently supplied public key; use only synthetic proof fixtures. Production and physical acceptance remain gated.\n"

def canonical(value):return json.dumps(value,sort_keys=True,separators=(",",":"),ensure_ascii=True).encode()
def describe(name,data):return {"name":name,"size":len(data),"sha256":sha256(data).hexdigest()}
def check(files):
    if tuple(files)!=NAMES:raise ValueError("Wrong package members")
    for lane in LANES:
        meta=PIN[lane];data=files[meta["name"]]
        if not 0<len(data)<=MAX or sha256(data).hexdigest()!=meta["sha256"]:raise ValueError("Wrong exact artifact")
        if lane=="windows":
            pointer=int.from_bytes(data[60:64],"little")
            if data[:2]!=b"MZ" or data[pointer:pointer+6]!=b"PE\0\0\x64\x86":raise ValueError("Wrong native PE")
        else:
            with ZipFile(BytesIO(data)) as z:
                expected={"AndroidManifest.xml","classes.dex"} if lane=="android" else {"__main__.py","lfc_owner/identity/owner-session-v1.json"}
                if not expected<=set(z.namelist()):raise ValueError("Wrong archive structure")
    if files["TEST-README.txt"]!=README or sha256(files["LLVM-LICENSE.txt"]).hexdigest()!="8d85c1057d742e597985c7d4e6320b015a9139385cff4cbae06ffc0ebe89afee":raise ValueError("Missing notices")

def pack(service,windows,android,license_file,out):
    supplied=(service,windows,android)
    for path,lane in zip(supplied,LANES,strict=True):
        if path.name!=PIN[lane]["name"] or not path.is_file() or path.is_symlink() or path.stat().st_size>MAX:raise ValueError("Unexpected artifact input")
    files={p.name:p.read_bytes() for p in supplied};files["TEST-README.txt"]=README;files["LLVM-LICENSE.txt"]=license_file.read_bytes();check(files)
    manifest=canonical({"schema_version":1,"component":"LFC-Thor-Master-Control-Panel","profile":"test","pins":PIN,"artifacts":[describe(name,raw) for name,raw in files.items()]})
    private=Ed25519PrivateKey.generate();signature=private.sign(DOMAIN+manifest);public=private.public_key().public_bytes_raw()
    out.mkdir(mode=0o700,parents=False,exist_ok=False)
    with ZipFile(out/"candidate.zip","x") as z:
        for name,data in files.items():
            info=ZipInfo(name,(1980,1,1,0,0,0));info.create_system=3;info.external_attr=0o100644<<16;info.compress_type=ZIP_STORED;z.writestr(info,data)
    (out/"manifest.json").write_bytes(manifest);(out/"manifest.ed25519").write_bytes(signature);(out/"test-public-key.bin").write_bytes(public)
    return public

def verify(directory,keyfile):
    public=keyfile.read_bytes();raw=(directory/"manifest.json").read_bytes();signature=(directory/"manifest.ed25519").read_bytes()
    if len(public)!=32 or len(signature)!=64 or not 0<len(raw)<=32768:raise ValueError("Invalid package signature context")
    Ed25519PublicKey.from_public_bytes(public).verify(signature,DOMAIN+raw)
    meta=json.loads(raw)
    if canonical(meta)!=raw or set(meta)!={"schema_version","component","profile","pins","artifacts"} or meta["schema_version"]!=1 or meta["component"]!="LFC-Thor-Master-Control-Panel" or meta["profile"]!="test" or meta["pins"]!=PIN:raise ValueError("Incorrect package pin")
    with ZipFile(directory/"candidate.zip") as z:
        if tuple(z.namelist())!=NAMES:raise ValueError("Wrong member set")
        files={}
        for info in z.infolist():
            if not 0<info.file_size<=MAX or info.compress_type!=ZIP_STORED:raise ValueError("Invalid package member")
            files[info.filename]=z.read(info)
    check(files)
    if [describe(n,files[n]) for n in NAMES]!=meta["artifacts"]:raise ValueError("Package changed")
    return files

def stage(directory,keyfile,root):
    files=verify(directory,keyfile);root.mkdir(mode=0o700,parents=True,exist_ok=True)
    info=root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077:raise ValueError("Protected staging parent required")
    target=root/("owner-test-"+PIN["service"]["source_commit"])
    if target.exists():raise ValueError("Already staged")
    with tempfile.TemporaryDirectory(dir=root) as temp:
        source=Path(temp)/"candidate";source.mkdir(mode=0o700)
        for name,data in files.items():(source/name).write_bytes(data)
        (source/"manifest.json").write_bytes((directory/"manifest.json").read_bytes());(source/"manifest.ed25519").write_bytes((directory/"manifest.ed25519").read_bytes())
        os.rename(source,target)
    return target

if __name__=="__main__":
    p=ArgumentParser(description=__doc__);s=p.add_subparsers(dest="command",required=True)
    a=s.add_parser("pack")
    for label in ("service","windows","android","license","out"):a.add_argument("--"+label,type=Path,required=True)
    for command in ("verify","stage"):
        a=s.add_parser(command);a.add_argument("--package",type=Path,required=True);a.add_argument("--trusted-test-public-key",type=Path,required=True)
        if command=="stage":a.add_argument("--root",type=Path,required=True)
    args=p.parse_args()
    if args.command=="pack":pack(args.service,args.windows,args.android,args.license,args.out);print("Signed isolated owner candidate; no OS install.")
    elif args.command=="verify":verify(args.package,args.trusted_test_public_key);print("Verified exact owner test service and client artifacts.")
    else:print(stage(args.package,args.trusted_test_public_key,args.root))
