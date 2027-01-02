"""Compile-free checks of the distinct Android native and portable identity."""
from pathlib import Path
import json
import sys
import unittest
import xml.etree.ElementTree as ET

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"scripts"))
import build_android

NS="{http://schemas.android.com/apk/res/android}"

class CandidateIdentity(unittest.TestCase):
    def setUp(self):
        self.pin=json.loads((ROOT/"config/owner-android-pin.json").read_text())
        self.manifest=(ROOT/"native/android/src/main/AndroidManifest.xml").read_bytes()
    def test_exact_current_build_identity(self):
        self.assertEqual(self.pin["client_version"],"0.1.0-dev.25")
        self.assertEqual(build_android.artifact_name(self.pin,"apk",self.manifest),"lfc-owner-android-0.1.0-dev.25-unsigned.apk")
        self.assertEqual(build_android.artifact_name(self.pin,"portable",self.manifest),"lfc-owner-android-portable-0.1.0-dev.25.jar")
    def test_wrong_label_or_mode_denied(self):
        for version in ("0.1.0-dev.23","0.1.0-dev.26","../output",None):
            with self.subTest(version=version),self.assertRaises(ValueError):
                build_android.artifact_name({**self.pin,"client_version":version},"apk",self.manifest)
        with self.assertRaises(ValueError):build_android.artifact_name(self.pin,"unknown",self.manifest)
    def test_manifest_version_and_package_must_match(self):
        root=ET.fromstring(self.manifest)
        self.assertEqual((root.get("package"),root.get(NS+"versionCode"),root.get(NS+"versionName")),("lfc.owner.android","25","0.1.0-dev.25"))
        for k,v in (("package","lfc.invalid"),(NS+"versionCode","22"),(NS+"versionName","0.1.0-dev.22")):
            with self.subTest(field=k):
                altered=ET.fromstring(self.manifest);altered.set(k,v)
                with self.assertRaises(ValueError):
                    build_android.artifact_name(self.pin,"apk",ET.tostring(altered))
    def test_exact_reviewed_provider_and_existing_scope(self):
        self.assertEqual(self.pin["provider_version"],"0.1.0-dev.40")
        self.assertEqual(self.pin["provider_sha256"],"c2fba1945638a37994b32a5b6d63aa33f560351e89e841de3242c4915d33619f")
        self.assertEqual(self.pin["contract_sha256"],"84c87aaa319a5f1f724392cc4d37c1f5ef210a8aba83dd3d0385c220cb483d35")
        self.assertEqual((self.pin["profile"],self.pin["audience"]),("test","lfc-owner-android-api"))

if __name__=="__main__":unittest.main()
