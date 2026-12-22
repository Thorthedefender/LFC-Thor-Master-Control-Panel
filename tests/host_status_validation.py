"""Exact native portable host diagnostics rendering and malformed-sample denial."""
from pathlib import Path
import json,subprocess,sys,tempfile
ROOT=Path(__file__).resolve().parents[1]
ORG="aabbccdd-1234-4321-a123-abcde1234001"
EVENT="aabbccdd-1234-4321-a123-abcde1234002"
TARGET="aabbccdd-1234-4321-a123-abcde1234003"

def sample():
    return {"target_id":TARGET,"worker_status":"running","uptime_seconds":123,"maintenance_status":"not-in-maintenance",
            "configuration":{"heartbeat_interval_ms":100,"health_timeout_ms":2000},"events":[{"state":"completed","at_epoch":95}],
            "host_sample":{"contract_version":"1.0.0","profile":"test","org_id":ORG,"event_id":EVENT,"sampled_at_epoch":100,"status":"ready",
                "metrics":{"architecture":"armv7l","logical_cpus":4,"memory_total_kib":1048576,"memory_available_kib":524288,"fixture_disk_total_bytes":1073741824,"fixture_disk_free_bytes":536870912,
                           "os_uptime_seconds":90000,"load_1_milli":250,"load_5_milli":1000,"load_15_milli":1250}}}

def run(binary,jar):
    with tempfile.TemporaryDirectory(prefix="lfc-host-render-") as temp:
        root=Path(temp);f=root/"sample.json"
        commands=([str(binary),"validate-host-json"],["java","-cp",str(jar),"lfc.owner.android.PortableMain","validate-host-json"])
        def check(row,accepted=True):
            f.write_text(json.dumps(row))
            out=[]
            for command in commands:
                p=subprocess.run([*command,str(f),ORG,EVENT,TARGET],capture_output=True,text=True,timeout=10)
                assert (p.returncode==0)==accepted,(p.returncode,p.stderr)
                out.append(p.stdout)
            return out
        for rendered in check(sample()):
            assert "armv7l" in rendered and "512 / 1024 MiB" in rendered and "0.250 / 1.000 / 1.250" in rendered and "not CPU %" in rendered
        row=sample();row["host_sample"].update(status="unavailable",metrics=None)
        for rendered in check(row):assert "Unavailable; no cached measurement" in rendered
        variants=[("host_sample", "sampled_at_epoch", 69),("host_sample","org_id",EVENT),("host_sample","profile","production"),
                  ("metrics","memory_available_kib",1048577),("metrics","fixture_disk_free_bytes",1073741825),("metrics","architecture","secret-hostname"),
                  ("metrics","logical_cpus",0),("metrics","load_1_milli",-1),("metrics","load_5_milli",True),("row","target_id",ORG),
                  ("row","maintenance_status","stopped"),("row","events",[{"state":"raw-log","at_epoch":95}])]
        for section,key,value in variants:
            row=sample();target=row if section=="row" else row["host_sample"] if section=="host_sample" else row["host_sample"]["metrics"]
            target[key]=value;check(row,False)
        row=sample();row["host_sample"]["status"]="unavailable";check(row,False)
        row=sample();row["host_sample"]["metrics"]["hostname"]="not allowed";check(row,False)
        row=sample();row["events"]=[{"state":"completed","at_epoch":95}]*26;check(row,False)
        row=sample();row["events"]=[{"state":"completed","at_epoch":106}];check(row,False)
        row=sample();row["unexpected"]="x"*20000;check(row,False)
    print("Actual C++ and Java host sample renderers: ready/unavailable, exact scope, freshness, integer bounds, extra/private fields denied.")
if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute())
