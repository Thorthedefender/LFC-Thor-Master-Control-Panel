"""Compile-free checks for the distinct local Windows candidate identity."""
from pathlib import Path
import json
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import build_windows

class CandidateIdentity(unittest.TestCase):
    def setUp(self):
        self.pin=json.loads((ROOT/"config/owner-windows-pin.json").read_text())
        self.version="0.1.0-dev.25"

    def test_current_exact_native_and_portable_names(self):
        self.assertEqual(self.pin["client_version"],self.version)
        self.assertEqual(build_windows.artifact_name(self.pin,"windows"),"lfc-owner-windows-0.1.0-dev.25.exe")
        self.assertEqual(build_windows.artifact_name(self.pin,"portable"),"lfc-owner-windows-portable-0.1.0-dev.25")

    def test_previous_or_arbitrary_version_cannot_label_current_build(self):
        for version in ("0.1.0-dev.24","0.1.0-dev.26","../output",None):
            with self.subTest(version=version):
                with self.assertRaises(ValueError):
                    build_windows.artifact_name({**self.pin,"client_version":version},"windows")
        with self.assertRaises(ValueError):
            build_windows.artifact_name(self.pin,"unknown")

    def test_owner_provider_and_contract_pins_unchanged(self):
        self.assertEqual(self.pin["provider_version"],"0.1.0-dev.38")
        self.assertEqual(self.pin["provider_sha256"],"0e486434afd7ac719ccb95d6b1f5b396e5096caf504896b2a96525f417da9332")
        self.assertEqual(self.pin["contract_sha256"],"84c87aaa319a5f1f724392cc4d37c1f5ef210a8aba83dd3d0385c220cb483d35")
        self.assertEqual(self.pin["profile"],"test")
        self.assertEqual(self.pin["audience"],"lfc-owner-windows-api")

if __name__=="__main__":
    unittest.main()
