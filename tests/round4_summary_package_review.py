"""Detached archive inventory for current read-only aggregate summary contracts."""
import argparse
from hashlib import sha256
import json
from pathlib import Path
import unittest
from zipfile import ZipFile

ROOT = Path(__file__).resolve().parents[1]
PINS = {
    "master": "0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332",
    "prior_staff": "6d81f43d742adba5e2be0f1b81be92aefc3da5a3e93061abc143dfb9dbd8f098",
    "prior_reg": "6f5046944b8f0b03282319618c74092c641c57fd52c471688fd85f05eb46d862",
    "staff": "49923d45257ab102d89b7ab21c4ce9057bbee61334e724280e3f026502808a69",
    "reg": "db7d1a9f0000a0d2a0e8c037b07ec2dd55ac14f12858c62e107cf40d167be856",
}
ROWS = (
    ("staff", "LFC-Staff-System", "staff_system", "staff-summary-v1.json",
     "0.1.0-dev.38", "0.1.0-dev.39", "50cc2fd3d71b8f07f1d467bb892b80e932f426d51a8182a281447c0ca40213e0"),
    ("reg", "LFC-Reg-System", "reg_system", "reg-summary-v1.json",
     "0.1.0-dev.33", "0.1.0-dev.35", "b292a964679c503b38218c26f7e5a9babca7455b42b95619e4d303e2dad87d0b"),
)

def digest(raw):
    return sha256(raw).hexdigest()

def version_enum(contract):
    return contract["components"]["schemas"]["OwnerSummary"]["properties"]["provider_version"]

def run(paths):
    for key, expected in PINS.items():
        p=paths[key].absolute()
        if p.resolve(strict=True)!=p or not p.is_file() or digest(p.read_bytes())!=expected:
            raise ValueError("Exact package input mismatch")

    class SummaryReview(unittest.TestCase):
        def test_previous_contracts_match_exact_provider_and_local_bytes(self):
            with ZipFile(paths["master"]) as m:
                p=json.loads(m.read("lfc_owner/summary/provider-pins.json"))
                for key,provider,component,local,old_version,_,_ in ROWS:
                    with self.subTest(provider=provider), ZipFile(paths["prior_"+key]) as old:
                        b=m.read("lfc_owner/summary/"+local)
                        self.assertEqual(b,(ROOT/"src/lfc_owner/summary"/local).read_bytes())
                        self.assertEqual(b,old.read(component+"/summary/owner-summary-v1.json"))
                        self.assertEqual(digest(b),p[provider]["contract_sha256"])
                        self.assertEqual(p[provider]["artifact_sha256"],PINS["prior_"+key])
                        self.assertEqual(p[provider]["version"],old_version)

        def test_current_staff_summary_version_only(self):
            self.compare_successor(ROWS[0])

        def test_current_registration_summary_version_only(self):
            self.compare_successor(ROWS[1])

        def compare_successor(self,row):
            key,provider,component,local,old_version,new_version,expected_digest=row
            with ZipFile(paths["master"]) as m,ZipFile(paths[key]) as new:
                old_raw=m.read("lfc_owner/summary/"+local)
                current_raw=new.read(component+"/summary/owner-summary-v1.json")
                self.assertEqual(digest(current_raw),expected_digest)
                self.assertNotEqual(digest(old_raw),digest(current_raw))
                old,current=json.loads(old_raw),json.loads(current_raw)
                self.assertEqual(version_enum(old)["enum"],[old_version])
                self.assertEqual(version_enum(current)["enum"],[new_version])
                # Compare detached parsed data only; do not alter an archive, pin or validator.
                version_enum(old)["enum"]=[new_version]
                self.assertEqual(old,current)
                fp=json.loads(new.read(component+"/foundation-pin.json"))
                mp=json.loads(m.read("lfc_owner/foundation-pin.json"))
                for name in ("version","source_commit"):
                    self.assertEqual(fp[name],mp[name])

    return unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(SummaryReview)).wasSuccessful()

if __name__=="__main__":
    parser=argparse.ArgumentParser(description=__doc__)
    for name in PINS:
        parser.add_argument("--"+name.replace("_","-"),required=True,type=Path)
    raise SystemExit(0 if run(vars(parser.parse_args())) else 1)
