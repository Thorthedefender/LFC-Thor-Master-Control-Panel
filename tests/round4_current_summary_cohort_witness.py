"""Verified current owning source inputs to the disposable Master summary fixture.
No native build/admission, signing, external network, or actual owner enrollment.
Historical package-backed fixture keeps its immutable artifact admission.
"""
from hashlib import sha1,sha256
from pathlib import Path
import json,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
STAFF_TREE="3f43b0f596f1996c3c9ffdda65af2e8740761d19"
REG_TREE="d7cf5254d389af98a48df61b16edcce95e1e446e"

def verify_source(root,tree):
    if subprocess.check_output(["git","-C",str(root),"rev-parse","HEAD^{tree}"],text=True).strip()!=tree:
        raise ValueError("Exact reviewed source tree required")
    if subprocess.check_output(["git","-C",str(root),"status","--porcelain"],text=True):
        raise ValueError("Clean reviewed source required")
    raw=subprocess.check_output(["git","-C",str(root),"ls-tree","-rz","HEAD","src"])
    expected=set()
    for entry in filter(None,raw.split(b"\0")):
        meta,name=entry.split(b"\t",1);mode,kind,digest=meta.decode().split()
        name=name.decode();path=root/name
        if mode!="100644" or kind!="blob" or path.is_symlink() or not path.is_file():
            raise ValueError("Unexpected source entry")
        data=path.read_bytes()
        if sha1(b"blob "+str(len(data)).encode()+b"\0"+data).hexdigest()!=digest:
            raise ValueError("Source blob differs")
        expected.add(name)
    actual={str(p.relative_to(root)) for p in (root/"src").rglob("*") if not p.is_dir() or p.is_symlink()}
    if not expected or expected!=actual:raise ValueError("Source inventory differs")
    return len(expected)

def verify_inputs(staff,reg,staff_tree,reg_tree):
    counts=(verify_source(staff,staff_tree),verify_source(reg,reg_tree))
    pinroot=ROOT/"src/lfc_owner/summary"
    pins=json.loads((pinroot/"provider-pins.json").read_bytes())
    for name,root,module in (("LFC-Staff-System",staff,"staff_system"),("LFC-Reg-System",reg,"reg_system")):
        pin=pins[name]
        raw=(root/"src"/module/"summary/owner-summary-v1.json").read_bytes()
        if sha256(raw).hexdigest()!=pin["contract_sha256"] or raw!=(pinroot/pin["contract"]).read_bytes():
            raise ValueError("Owning summary contract differs")
    # Registration's independent Staff event-reference contract is unchanged.
    pinroot=reg/"src/reg_system/integration"
    pin=json.loads((pinroot/"staff-provider-pin.json").read_bytes())
    raw=(staff/"src/staff_system/integration/event-reference-v1.json").read_bytes()
    if sha256(raw).hexdigest()!=pin["contract_sha256"] or raw!=(pinroot/"event-reference-v1.json").read_bytes():
        raise ValueError("Owning event reference contract differs")
    print("Verified exact Staff/Reg source blobs:",*counts,flush=True)
    return counts

def main(candidate,staff,reg,cpp,java,*,staff_tree=STAFF_TREE,reg_tree=REG_TREE,closure_reconciliation=False):
    verify_inputs(staff,reg,staff_tree,reg_tree)
    from owner_summary import run_suite
    run_suite(candidate,staff/"src",reg/"src",renderers=(cpp,java),closure_reconciliation=closure_reconciliation)

if __name__=="__main__":
    if len(sys.argv)!=6:raise SystemExit("Usage: witness SIGNED_FOUNDATION EXACT_STAFF EXACT_REG CPP JAVA_CLASSES")
    main(*(Path(p).resolve(strict=True) for p in sys.argv[1:]))
