"""Offline native read-only report-window parity, no host or network requests.

Usage: python tests/round4_report_view.py WINDOWS_TEST_BINARY JAVA_CLASSPATH
"""
from copy import deepcopy
from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile

EVENT = "11111111-1111-4111-8111-111111111111"

def cases():
    row = {"occurred_at_utc": "1970-01-01T00:16:35.000001Z",
           "component": "host-updater", "result": "rollback-verified",
           "code": "UPDATE_ROLLBACK_VERIFIED", "recovery": "known-good-restored",
           "release_sequence": 6}
    second = dict(row, occurred_at_utc="1970-01-01T00:16:35.999999Z",
                  result="activated", code="UPDATE_ACTIVATED", recovery="health-checked",
                  release_sequence=8)
    base = {"target_id": EVENT, "reports": {"schema_version": 1, "profile": "test",
            "status": "available", "observed_at": 1000, "rows": [row, second],
            "live_health_verified": False, "operations_enabled": False}}
    yield ("bounded chronological history", base,
           ("Status: available", "Observation age: 0 s",
            "Returned reports: 2 of at most 20; not complete history.",
            "1970-01-01T00:16:35.999999 UTC | UPDATE_ACTIVATED | sequence 8",
            "1970-01-01T00:16:35.000001 UTC | UPDATE_ROLLBACK_VERIFIED | sequence 6"), True, ())
    earlier = deepcopy(base); earlier["reports"]["observed_at"] = 997
    yield ("sample age", earlier, ("Observation age: 3 s",), False, ())
    future = deepcopy(base); future["reports"]["observed_at"] = 1003
    yield ("future tolerance", future, ("Observation clock offset: +3 s",), False, ())
    for state in ("busy", "unavailable", "available"):
        held = deepcopy(base); held["reports"].update(status=state, rows=[])
        required = ("Status: "+state, "No cached history.") if state != "available" else (
            "Status: available", "Returned reports: 0 of at most 20; not complete history.",
            "No release reports in this returned window.")
        forbidden = ("UPDATE_ACTIVATED", "UPDATE_ROLLBACK_VERIFIED")
        if state != "available": forbidden += ("Returned reports:", "No release reports in this returned window.")
        yield (state+" empty", held, required, False, forbidden)
    for label, change in (("stale", {"observed_at": 969}), ("future", {"observed_at": 1006}),
                          ("inconsistent busy", {"status": "busy"}),
                          ("inconsistent unavailable", {"status": "unavailable"}),
                          ("claimed health", {"live_health_verified": True}),
                          ("operations", {"operations_enabled": True}),
                          ("overfull", {"rows": [row]*21}), ("misordered", {"rows": [second,row]})):
        v = deepcopy(base); v["reports"].update(change); yield (label,v,None,False,())
    v = deepcopy(base); v["reports"]["rows"][0]["code"]="SYNTHETIC-SECRET"
    yield ("unrecognized code",v,None,False,())

def main():
    w = str(Path(sys.argv[1]).resolve())
    j = os.pathsep.join(str(Path(s).resolve()) for s in sys.argv[2].split(os.pathsep))
    commands = ([w], ["java","-cp",j,"lfc.owner.android.api.Round4ReportViewTest"])
    count=0; failed=[]
    with tempfile.TemporaryDirectory(prefix="lfc-r4-reports-") as root:
        path=Path(root)/"fixture.json"
        for label,value,required,chronology,forbidden in cases():
            path.write_text(json.dumps(value))
            results=[]
            for lane,cmd in zip(("windows","android"),commands):
                count+=1
                r=subprocess.run([*cmd,str(path)],capture_output=True,text=True,timeout=10)
                if required is None:
                    ok=r.returncode==2 and not r.stdout and "SYNTHETIC-SECRET" not in r.stderr
                else:
                    ok=r.returncode==0 and all(x in r.stdout for x in required) and not any(x in r.stdout for x in forbidden)
                    if chronology: ok=ok and r.stdout.index("UPDATE_ACTIVATED")<r.stdout.index("UPDATE_ROLLBACK_VERIFIED")
                    results.append(r.stdout.removesuffix("\n"))
                if not ok: failed.append(lane+": "+label)
            if required is not None:
                count+=1
                if len(results)!=2 or results[0]!=results[1]:failed.append("parity: "+label)
    print(f"{count-len(failed)}/{count} portable report checks passed")
    if failed:
        print("Failed: "+", ".join(failed))
        return 1
    return 0

if __name__=="__main__":
    raise SystemExit(main())
