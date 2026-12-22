"""Provider contract parsing and fail-closed native status response validation."""
from copy import deepcopy
from pathlib import Path
import sys,unittest
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.values import new_id
        from lfc_owner.updates.validation import contract,validate_envelope,_LANES
        schema=contract();org,event=new_id(),new_id()
        current={"sequence":1,"release_id":new_id(),"components":{name:"0.1.0-dev.1" for name in _LANES}}
        base={"contract_version":"1.0.0","profile":"test","org_id":org,"event_id":event,"sampled_at_epoch":100,
              "update":{"schema_version":1,"profile":"test","status":"available","channel":"development-test",
                        "host_platform":"linux-x86_64-cpython312","current":current,"pending":None,"highwater":1,
                        "blocked":False,"journal_result":"activated","live_health_verified":False}}
        def validate(value):return validate_envelope(value,org,event,100,schema)
        class Cases(unittest.TestCase):
            def test_valid_and_empty_busy_snapshot(self):
                self.assertEqual(validate(base),base)
                arm=deepcopy(base);arm["update"]["host_platform"]="linux-armv7-cpython313"
                self.assertEqual(validate(arm),arm)
                busy=deepcopy(base);busy["update"].update(status="busy",channel=None,host_platform=None,current=None,
                        pending=None,highwater=None,blocked=None,journal_result=None)
                self.assertEqual(validate(busy),busy)
                busy["update"]["current"]=current
                with self.assertRaises(ValueError):validate(busy)
            def test_reject_invalid_private_or_stale_data(self):
                for change in (
                    {"sampled_at_epoch":69},{"sampled_at_epoch":106},{"org_id":new_id()},{"event_id":new_id()},
                    {"contract_version":"2.0.0"},{"private_path":"/private"},
                ):
                    with self.subTest(change=change),self.assertRaises(ValueError):validate(base|change)
                for change in (
                    {"status":"unavailable"},{"live_health_verified":True},{"channel":"production"},{"host_platform":"linux-armv6-cpython313"},{"host_platform":"linux-armv7-cpython314"},
                    {"current":current|{"path":"/private"}},{"highwater":0},{"blocked":True},
                    {"current":current|{"components":current["components"]|{"owner-service":"/private"}}},
                    {"pending":current},{"journal_result":"SYNTHETIC-PRIVATE"},
                ):
                    value=deepcopy(base);value["update"].update(change)
                    with self.subTest(change=change),self.assertRaises(ValueError):validate(value)
        return 0 if unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(Cases)).wasSuccessful() else 1
if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
