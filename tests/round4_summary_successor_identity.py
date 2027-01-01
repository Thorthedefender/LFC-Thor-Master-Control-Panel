"""Prospective unsigned Master40 provider pins; prior signed Master39 remains immutable."""
from hashlib import sha256
import json
from pathlib import Path
import sys
from zipfile import ZipFile

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.consume_pin import parse_pin,verify_pin
from lfc_owner import SERVICE,VERSION

def digest(data):
    return sha256(data).hexdigest()

ROWS=(
 ("LFC-Staff-System","staff_system","0.1.0-dev.40","78bd4cd7820ab8ec36efa3c9c0e7a52dad7df8a3",
  "0e4cfb314d310ad5e6e52b0e04557eda8ccbe1b15f429c9d4304c8c968d3f46d",
  "3b31b9209ccfbb4bcec0bce8c221721dc26f1345d5863722131b2a3e2c8a87d5"),
 ("LFC-Reg-System","reg_system","0.1.0-dev.36","c356710f716e1db363041a625e816ba744373d45",
  "d0095ec4c7f4df51ca08b091d5d7ef7d62978a9d4a54127f5c5da9557a105137",
  "d145859a7471ea3ae298b15b50b1196f099d7d3f3a39b547f4b4c08ea1721dfb"),
)

def verify(candidate,prior,staff,reg):
    assert VERSION=="0.1.0-dev.40"
    source=ROOT/"src/lfc_owner"
    pin=parse_pin((source/"foundation-pin.json").read_bytes(),SERVICE)
    assert pin["version"]=="0.1.0-dev.67" and pin["source_commit"]=="7432113f496138ef8b9bdf8d4ea61d01a992b24b"
    artifacts=verify_pin(candidate,pin)
    with ZipFile(candidate/pin["artifacts"][1]["name"]) as z:
        matrix=json.loads(z.read("registry/consumer-compatibility.json"))
        assert "0.1.0-dev.67" in json.dumps(matrix)
    assert digest(prior.read_bytes())=="d420495d213353f0583ace690d448a71f28347ab86c35be89e7e49cf21c15b96"
    actual=json.loads((source/"summary/provider-pins.json").read_bytes())
    with ZipFile(prior) as old:
        expected=json.loads(old.read("lfc_owner/summary/provider-pins.json"))
        old_foundation=json.loads(old.read("lfc_owner/foundation-pin.json"))
        for field in ("consumer","provider","required_capabilities","status","schema_version"):
            assert pin[field]==old_foundation[field]
        for row,package in zip(ROWS,(staff,reg),strict=True):
            name,module,version,commit,package_sha,contract_sha=row
            assert digest(package.read_bytes())==package_sha
            prior_pin=expected[name];local=prior_pin["contract"]
            old_contract=json.loads(old.read("lfc_owner/summary/"+local))
            old_contract["components"]["schemas"]["OwnerSummary"]["properties"]["provider_version"]["enum"]=[version]
            with ZipFile(package) as z:
                raw=z.read(module+"/summary/owner-summary-v1.json")
                assert digest(raw)==contract_sha and json.loads(raw)==old_contract
                assert raw==(source/"summary"/local).read_bytes()
            prior_pin.update(version=version,source_commit=commit,artifact_sha256=package_sha,contract_sha256=contract_sha)
        assert actual==expected
    print("Exact Foundation67 registry and Staff40/Reg36 summary contract/pin changes verified; Master39 remains immutable.")

if __name__=="__main__":
    verify(*(Path(p).resolve(strict=True) for p in sys.argv[1:]))
