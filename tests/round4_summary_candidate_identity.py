"""Exact read-only summary metadata review, no service or account operations."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    "prior": "0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332",
    "staff": "49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69",
    "reg": "db7d1a9f0000a0d2a0e8c037b07ec2dd55ac14f12858c62e107cf40d167be856",
}
ROWS=(
    ("staff","LFC-Staff-System","staff_system","staff-summary-v1.json","0.1.0-dev.39",
     "4d14227868c411d67a4b919dd96a0bb06c2449a3","50cc2fd3d71b8f07f1d467bb892b80e932f426d51a8182a281447c0ca40213e0"),
    ("reg","LFC-Reg-System","reg_system","reg-summary-v1.json","0.1.0-dev.35",
     "2bf62f13818733ca67d9f4f4d139f1aa5f17ada0","b292a964679c503b38218c26f7e5a9babca7455b42b95619e4d303e2dad87d0b"),
)

def digest(raw):
    return sha256(raw).hexdigest()

def run(paths):
    for key,expected in PINS.items():
        p=paths[key].absolute()
        if p.resolve(strict=True)!=p or not p.is_file() or digest(p.read_bytes())!=expected:
            raise ValueError("Exact package input mismatch")
    source=ROOT/"src/lfc_owner/summary"

    class CandidateReview(unittest.TestCase):
        def test_changed_metadata_is_exact_and_only_reviewed_fields(self):
            with ZipFile(paths["prior"]) as old:
                expected=json.loads(old.read("lfc_owner/summary/provider-pins.json"))
                actual=json.loads((source/"provider-pins.json").read_bytes())
                for key,provider,component,local,version,commit,contract_digest in ROWS:
                    expected[provider].update(version=version,source_commit=commit,
                                              artifact_sha256=PINS[key],contract_sha256=contract_digest)
                self.assertEqual(actual,expected)

        def compare(self,row):
            key,provider,component,local,version,commit,contract_digest=row
            with ZipFile(paths[key]) as upstream:
                raw=upstream.read(component+"/summary/owner-summary-v1.json")
                self.assertEqual(digest(raw),contract_digest)
                self.assertEqual((source/local).read_bytes(),raw)
                contract=json.loads(raw)
                self.assertEqual(contract["components"]["schemas"]["OwnerSummary"]["properties"]["provider_version"]["enum"],[version])

        def test_exact_staff_summary(self):
            self.compare(ROWS[0])

        def test_exact_registration_summary(self):
            self.compare(ROWS[1])

    return unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(CandidateReview)).wasSuccessful()

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in PINS:
        parser.add_argument("--"+name,required=True,type=Path)
    raise SystemExit(0 if run(vars(parser.parse_args())) else 1)
