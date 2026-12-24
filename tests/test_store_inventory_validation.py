"""Reject unexpected metadata/authority; return only fresh bounded store fields."""
from copy import deepcopy
import unittest
from lfc_owner.identity.store_inventory_validation import contract,validate


class StoreInventoryValidationTests(unittest.TestCase):
    def setUp(self):
        self.schema=contract();self.now=15000
        self.binding=("org","event","a"*64,"b"*64)
        self.data={"schema_version":1,"profile":"test","status":"available","observed_at":self.now,
                   "current_sequence":37,"generation":"recovery","retained_anchor":True,"pending_recovery":False,
                   "stores":{name:{"owner":owner,"integrity":"verified","snapshot_bytes":512,"applied_migrations":3,"latest_migration":3}
                             for name,owner in self.schema["store_owners"].items()},
                   "read_only":True,"live_health_checked":False,"operations_enabled":False}
        self.envelope={"contract_version":"1.0.0","profile":"test","org_id":"org","event_id":"event",
                       "bench_profile_sha256":"a"*64,"host_binding_sha256":"b"*64,"inventory":self.data}

    def check(self,value):return validate(value,*self.binding,self.now,self.schema)

    def test_exact_redacted_inventory(self):
        result=self.check(self.envelope)
        self.assertEqual(result,{"target_id":"event","inventory":self.data})
        self.assertIsNot(result["inventory"],self.data)
        self.assertNotIn("host_binding_sha256",result)
        self.assertNotIn("bench_profile_sha256",result)

    def test_busy_and_unavailable_require_no_stale_metadata(self):
        for state in ("busy","unavailable"):
            item=deepcopy(self.envelope);row=item["inventory"];row["status"]=state
            with self.assertRaises(ValueError):self.check(item)
            row.update({"stores":{},"current_sequence":None,"generation":None,"retained_anchor":None,"pending_recovery":None})
            self.assertEqual(self.check(item)["inventory"],row)

    def test_name_scope_freshness_flags_and_bounds(self):
        for key,value in (("org_id","other"),("event_id","other"),("host_binding_sha256","c"*64),
                          ("bench_profile_sha256","c"*64),("raw_records",[])):
            item=deepcopy(self.envelope);item[key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.check(item)
        for key,value in (("schema_version",True),("profile","production"),("observed_at",self.now-31),
                          ("observed_at",self.now+6),("read_only",False),("live_health_checked",True),
                          ("operations_enabled",True),("current_sequence",True),("generation","other"),
                          ("retained_anchor",0),("pending_recovery",1),("raw_rows",[])):
            item=deepcopy(self.envelope);item["inventory"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.check(item)
        for key,value in (("owner","other"),("integrity","unverified"),("snapshot_bytes",16777217),
                          ("snapshot_bytes",99),("snapshot_bytes",True),("applied_migrations",4),
                          ("latest_migration",False),("path","private"),("sha256","c"*64)):
            item=deepcopy(self.envelope);item["inventory"]["stores"]["reg"][key]=value
            with self.subTest(key=key),self.assertRaises(ValueError):self.check(item)
        item=deepcopy(self.envelope);del item["inventory"]["stores"]["reg"]
        with self.assertRaises(ValueError):self.check(item)
