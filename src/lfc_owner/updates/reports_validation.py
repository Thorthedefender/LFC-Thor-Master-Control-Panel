"""Fixed redacted TEST report contract; no unvalidated host data crosses owner API."""
from datetime import datetime
from hashlib import sha256
from importlib.resources import files
import json,re

HASH=re.compile(r"[a-f0-9]{64}")
TIME=re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\.[0-9]{6}Z")
CONTRACT_SHA="6e9f0e8ec055b4fa791ed2c9302bec73a1ec99479cfa8c2331c9a6ca7567ec7e"

def require(condition):
    if not condition:raise ValueError("Exact redacted TEST report contract denied")

def contract():
    raw=files("lfc_owner.identity").joinpath("owner-registered-reports-v1.json").read_bytes()
    require(sha256(raw).hexdigest()==CONTRACT_SHA)
    return json.loads(raw)

def validate(envelope,org,event,profile_sha,host_sha,now,schema):
    require(type(envelope) is dict and set(envelope)=={"contract_version","profile","org_id","event_id",
            "bench_profile_sha256","host_binding_sha256","reports"}
            and envelope["contract_version"]=="1.0.0" and envelope["profile"]=="test"
            and (envelope["org_id"],envelope["event_id"],envelope["bench_profile_sha256"],envelope["host_binding_sha256"])==(org,event,profile_sha,host_sha))
    row=envelope["reports"]
    require(type(row) is dict and set(row)=={"schema_version","profile","status","observed_at","rows","live_health_verified","operations_enabled"}
            and type(row["schema_version"]) is int and row["schema_version"]==1 and row["profile"]=="test"
            and row["status"] in ("available","busy","unavailable")
            and type(row["observed_at"]) is int and -5<=now-row["observed_at"]<=30
            and row["live_health_verified"] is False and row["operations_enabled"] is False
            and type(row["rows"]) is list and len(row["rows"])<=schema["maximum_rows"]
            and (row["status"]=="available" or not row["rows"]))
    prior=""
    for item in row["rows"]:
        require(type(item) is dict and set(item)=={"occurred_at_utc","component","result","code","recovery","release_sequence"}
                and all(type(item[k]) is str for k in ("occurred_at_utc","component","result","code","recovery"))
                and TIME.fullmatch(item["occurred_at_utc"]) and item["occurred_at_utc"]>=prior)
        stamp=datetime.fromisoformat(item["occurred_at_utc"].replace("Z","+00:00"))
        require(stamp.timestamp()<=row["observed_at"]+5)
        prior=item["occurred_at_utc"]
        expected=schema["outcomes"].get(item["component"],{}).get(item["result"])
        require(expected==[item["code"],item["recovery"]])
        seq=item["release_sequence"]
        require(seq is None or type(seq) is int and 1<=seq<=2147483647)
    return {"target_id":event,"reports":row}
