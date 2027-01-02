"""Review exact Master40/Foundation67 and untouched historical Windows sources."""
from pathlib import Path
from zipfile import ZipFile
from hashlib import sha256
import json,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path[:0]=[str(ROOT/"scripts"),str(ROOT/"src")]
from lfc_owner.consume_pin import parse_pin,verify_pin
from update_source_pin import verify_update_sources
from windows_bench_source_pin import verify_bench_sources
from report_source_pin import verify_report_sources
from store_inventory_source_pin import verify_store_inventory_sources

def verify(candidate,provider,prior):
    verify_pin(candidate,parse_pin((ROOT/"src/lfc_owner/foundation-pin.json").read_bytes(),"LFC-Thor-Master-Control-Panel"))
    pin=json.loads((ROOT/"config/owner-windows-pin.json").read_bytes())
    assert pin["provider_commit"]=="1f17e59b4fa8be44d0149bb2508532994e2c1c3f" and pin["provider_version"]=="0.1.0-dev.40"
    assert sha256(provider.read_bytes()).hexdigest()==pin["provider_sha256"]=="c2fba1945638a37994b32a5b6d63aa33f560351e89e841de3242c4915d33619f"
    assert sha256(prior.read_bytes()).hexdigest()=="d420495d213353f0583ace690d448a71f28347ab86c35be89e7e49cf21c15b96"
    verify_update_sources(ROOT,"windows");verify_bench_sources(ROOT)
    verify_report_sources(ROOT,provider,pin);verify_store_inventory_sources(ROOT,provider,pin)
    proof=json.loads((ROOT/"config/native-windows-owner-device-proof-pin.json").read_bytes())
    for name,digest in proof["files"].items():
        assert sha256((ROOT/name).read_bytes()).hexdigest()==digest
    with ZipFile(provider) as z,ZipFile(prior) as old:
        for n in old.namelist():
            if n.startswith("lfc_owner/identity/") and n.endswith(".json"):
                assert z.read(n)==old.read(n)==(ROOT/"src"/n).read_bytes()
    print("Verified Master40 exact identity contracts, Foundation67, native Windows source and report pins; Master39 remains historical.")

if __name__=="__main__":
    verify(*(Path(p).resolve(strict=True) for p in sys.argv[1:]))
