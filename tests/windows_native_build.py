"""Actual deterministic Windows GUI PE/x64 (not physical GUI runtime acceptance)."""
from pathlib import Path
import struct,sys,tempfile,subprocess
ROOT=Path(__file__).resolve().parents[1]

def run(candidate,provider,compiler,curl):
    with tempfile.TemporaryDirectory() as tmp:
        work=Path(tmp);files=[]
        for label in ("a","b"):
            out=work/label
            subprocess.run([sys.executable,str(ROOT/"scripts/build_windows.py"),"--candidate",str(candidate),"--provider",str(provider),"--output-dir",str(out),"--mode","windows","--compiler",compiler,"--curl",curl],check=True,timeout=130)
            files.append(next(out.glob("*.exe")).read_bytes())
        assert files[0]==files[1]
        data=files[0];offset=struct.unpack_from("<I",data,0x3c)[0]
        assert data[:2]==b"MZ" and data[offset:offset+4]==b"PE\0\0"
        assert struct.unpack_from("<H",data,offset+4)[0]==0x8664
        assert struct.unpack_from("<H",data,offset+24)[0]==0x20b
        assert struct.unpack_from("<H",data,offset+24+68)[0]==2 # Windows GUI subsystem
        assert b"CertCreateCertificateChainEngine" in data and b"BCryptVerifySignature" in data and b"CryptProtectData" in data and b"CryptUnprotectData" in data
        corrupt=work/"bad.pyz";corrupt.write_bytes(provider.read_bytes()+b"changed")
        denied=subprocess.run([sys.executable,str(ROOT/"scripts/build_windows.py"),"--candidate",str(candidate),"--provider",str(corrupt),"--output-dir",str(work/"bad"),"--mode","windows","--compiler",compiler,"--curl",curl],capture_output=True,timeout=10)
        assert denied.returncode!=0
    print("Exact owner provider pin and byte-identical native Windows x64 GUI PE builds passed.")
if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute(),str(Path(sys.argv[3]).absolute()),str(Path(sys.argv[4]).absolute()))
