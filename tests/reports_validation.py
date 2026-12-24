"""Strict report snapshot structure, freshness, scope and no raw records."""
from copy import deepcopy
from pathlib import Path
import sys
ROOT=Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.updates.reports_validation import contract,validate

def run():
    org="11111111-1111-4111-8111-111111111111";event="22222222-2222-4222-8222-222222222222"
    now=1760000000;schema=contract()
    row={"occurred_at_utc":"2025-10-09T08:00:00.000000Z","component":"host-updater","result":"rollback-verified",
         "code":"UPDATE_ROLLBACK_VERIFIED","recovery":"known-good-restored","release_sequence":4}
    body={"contract_version":"1.0.0","profile":"test","org_id":org,"event_id":event,
          "bench_profile_sha256":"1"*64,"host_binding_sha256":"2"*64,"reports":{"schema_version":1,
          "profile":"test","status":"available","observed_at":now,"rows":[row],"live_health_verified":False,"operations_enabled":False}}
    def read(data):return validate(data,org,event,"1"*64,"2"*64,now,schema)
    assert read(body)=={"target_id":event,"reports":body["reports"]}
    for change in (
        lambda x:x.update(host_binding_sha256="0"*64),lambda x:x.update(bench_profile_sha256="0"*64),
        lambda x:x.update(event_id=org),lambda x:x["reports"].update(observed_at=now-31),
        lambda x:x["reports"].update(observed_at=now+6),lambda x:x["reports"].update(status="busy"),
        lambda x:x["reports"].update(live_health_verified=True),lambda x:x["reports"].update(operations_enabled=True),
        lambda x:x["reports"]["rows"][0].update(code="SECRET"),lambda x:x["reports"]["rows"][0].update(path="/etc"),
        lambda x:x["reports"]["rows"][0].update(release_sequence=True),lambda x:x["reports"].update(rows=[row]*21),
        lambda x:x["reports"]["rows"][0].update(occurred_at_utc="2099-01-01T00:00:00.000000Z")):
        invalid=deepcopy(body);change(invalid)
        try:read(invalid);raise AssertionError("Invalid report accepted")
        except ValueError:pass
    for state in ("busy","unavailable"):
        quiet=deepcopy(body);quiet["reports"].update(status=state,rows=[])
        assert read(quiet)["reports"]["status"]==state
    print("PASS: exact report scope and internal pins stripped; stale, malformed, raw, unknown and over-bound responses denied.")

if __name__=="__main__":run()
