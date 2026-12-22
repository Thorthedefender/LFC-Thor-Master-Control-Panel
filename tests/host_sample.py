"""Bounded actual and unavailable test host samples; no stale fallback."""
from pathlib import Path
import sys,tempfile,unittest
from unittest.mock import patch
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate):
    with verified_foundation(candidate):
        from lfc_foundation.values import new_id
        from lfc_owner.targets import host_sample as h
        class HostSample(unittest.TestCase):
            def test_actual_and_unavailable(self):
                with tempfile.TemporaryDirectory() as d:
                    root=Path(d);org,event=new_id(),new_id()
                    ready=h.sample_host(root,org,event,clock=lambda:1000)
                    self.assertEqual(set(ready),h.ENVELOPE_FIELDS);self.assertEqual(ready["status"],"ready")
                    self.assertEqual(set(ready["metrics"]),h.METRIC_FIELDS);self.assertEqual(ready["sampled_at_epoch"],1000)
                    with patch.object(h.platform,"system",return_value="unsupported"):
                        row=h.sample_host(root,org,event,clock=lambda:1001)
                    self.assertEqual(row["status"],"unavailable");self.assertIsNone(row["metrics"]);self.assertEqual(row["sampled_at_epoch"],1001)
                    with patch.object(h,"_proc",return_value="MemTotal: 100 kB\nMemAvailable: 101 kB\n"):
                        row=h.sample_host(root,org,event,clock=lambda:1002)
                    self.assertEqual(row["status"],"unavailable");self.assertIsNone(row["metrics"])
                    with patch.object(h.os,"getloadavg",return_value=(float("nan"),0.,0.)):
                        self.assertEqual(h.sample_host(root,org,event)["status"],"unavailable")
                    self.assertEqual(h.sample_host(Path("relative"),org,event)["status"],"unavailable")
            def test_fixed_bounded_parsing(self):
                self.assertEqual(h._memory("MemTotal:      100 kB\nMemAvailable:  50 kB\nMemFree: 1 kB\n"),(100,50))
                for raw in ("MemTotal: 10 kB\n","MemTotal: 10 KiB\nMemAvailable: 3 kB\n","MemTotal: 10 kB\nMemTotal: 20 kB\nMemAvailable: 1 kB\n"):
                    with self.assertRaises((ValueError,KeyError)):h._memory(raw)
                self.assertEqual(h._uptime("12345.67 123.45\n"),12345)
                with self.assertRaises(ValueError):h._uptime("nan 123")
                with self.assertRaises(ValueError):h._proc("cmdline",100)
        result=unittest.TextTestRunner(verbosity=2).run(unittest.defaultTestLoader.loadTestsFromTestCase(HostSample))
        return 0 if result.wasSuccessful() else 1
if __name__=="__main__":raise SystemExit(run(Path(sys.argv[1]).absolute()))
