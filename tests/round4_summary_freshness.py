"""Final read-only aggregate freshness under sequential provider latency."""
from datetime import datetime,timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock
import sys
import unittest

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.summary.gateway import OwnerSummaryClient,SummaryGateway,PROVIDERS
from lfc_foundation.values import format_timestamp

ORG="11111111-1111-4111-8111-111111111111"
EVENT="22222222-2222-4222-8222-222222222222"

def timestamp(n):
    return format_timestamp(datetime.fromtimestamp(n,timezone.utc))

class FinalFreshness(unittest.TestCase):
    def setUp(self):
        self.now=1000
        self.clients={}
        for p in PROVIDERS:
            # Already-validated fetch is the test boundary. Actual owning
            # TLS/provider validation stays covered by owner_summary.py.
            client=object.__new__(OwnerSummaryClient)
            client.provider=p
            client.fetch=Mock()
            self.clients[p]=client
        self.gateway=SummaryGateway(ORG,EVENT,self.clients,clock=lambda:self.now)
        self.session=SimpleNamespace(org=ORG,event=EVENT)

    def read(self,staff_time,reg_time,final_time):
        self.clients[PROVIDERS[0]].fetch.return_value={"as_of":timestamp(staff_time),"event_revision":4,"event_state":"published"}
        def last(*args):
            self.now=final_time
            return {"as_of":timestamp(reg_time),"reference_revision":4,"reference_state":"published"}
        self.clients[PROVIDERS[1]].fetch.side_effect=last
        return self.gateway.report(self.session)

    def test_first_provider_aged_out_during_second_fetch(self):
        result=self.read(970,1001,1002)
        self.assertEqual(result["status"],"partial")
        self.assertIsNone(result["reference_aligned"])
        self.assertEqual(result["providers"][PROVIDERS[0]],{"status":"unavailable"})
        self.assertEqual(result["providers"][PROVIDERS[1]]["status"],"ready")
        self.assertEqual(result["sampled_at_epoch"],1002)

    def test_both_fresh_at_inclusive_boundary(self):
        result=self.read(970,1005,1000)
        self.assertEqual(result["status"],"ready")
        self.assertTrue(result["reference_aligned"])
        self.assertEqual(result["sampled_at_epoch"],1000)

    def test_clock_regression_withholds_future_observations(self):
        result=self.read(1000,1000,994)
        self.assertEqual(result["status"],"unavailable")
        self.assertIsNone(result["reference_aligned"])
        self.assertTrue(all(x=={"status":"unavailable"} for x in result["providers"].values()))

    def test_both_age_out_with_no_cached_data(self):
        result=self.read(970,971,1002)
        self.assertEqual(result["status"],"unavailable")
        self.assertIsNone(result["reference_aligned"])
        self.assertTrue(all(x=={"status":"unavailable"} for x in result["providers"].values()))

if __name__=="__main__":unittest.main()
