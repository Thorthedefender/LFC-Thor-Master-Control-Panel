"""Fixed minimized owning-store TEST contract; strip internal host/profile bindings."""
from hashlib import sha256
from importlib.resources import files
import json,re

HASH=re.compile(r"[a-f0-9]{64}")
CONTRACT_SHA="39ded764f8a1062d620fdcb0ce0ec735edab1937b811bbcc9b35f8fe403441e7"


def require(ok):
    if not ok:raise ValueError("Exact redacted TEST store inventory denied")


def contract():
    raw=files("lfc_owner.identity").joinpath("owner-registered-store-inventory-v1.json").read_bytes()
    require(sha256(raw).hexdigest()==CONTRACT_SHA)
    return json.loads(raw)


def validate(envelope,org,event,profile_sha,host_sha,now,schema):
    require(type(envelope) is dict and set(envelope)=={"contract_version","profile","org_id","event_id",
            "bench_profile_sha256","host_binding_sha256","inventory"}
            and envelope["contract_version"]==schema["contract_version"] and envelope["profile"]=="test"
            and (envelope["org_id"],envelope["event_id"],envelope["bench_profile_sha256"],envelope["host_binding_sha256"])==(org,event,profile_sha,host_sha))
    data=envelope["inventory"]
    require(type(data) is dict and set(data)=={"schema_version","profile","status","observed_at","current_sequence",
            "generation","retained_anchor","pending_recovery","stores","read_only","live_health_checked","operations_enabled"}
            and type(data["schema_version"]) is int and data["schema_version"]==1 and data["profile"]=="test"
            and data["status"] in ("available","busy","unavailable")
            and type(data["observed_at"]) is int and -5<=now-data["observed_at"]<=schema["maximum_age_seconds"]
            and data["read_only"] is True and data["live_health_checked"] is False and data["operations_enabled"] is False
            and type(data["stores"]) is dict)
    selected={"schema_version":1,"profile":"test","status":data["status"],"observed_at":data["observed_at"],
              "current_sequence":None,"generation":None,"retained_anchor":None,"pending_recovery":None,"stores":{},
              "read_only":True,"live_health_checked":False,"operations_enabled":False}
    if data["status"]!="available":
        require(not data["stores"] and all(data[k] is None for k in ("current_sequence","generation","retained_anchor","pending_recovery")))
        return {"target_id":event,"inventory":selected}
    require(type(data["current_sequence"]) is int and 1<=data["current_sequence"]<=2147483647
            and data["generation"] in ("original","migrated","recovery")
            and type(data["retained_anchor"]) is bool and type(data["pending_recovery"]) is bool
            and set(data["stores"])==set(schema["store_owners"]))
    for name,owner in schema["store_owners"].items():
        row=data["stores"][name]
        require(type(row) is dict and set(row)=={"owner","integrity","snapshot_bytes","applied_migrations","latest_migration"}
                and row["owner"]==owner and row["integrity"]=="verified"
                and type(row["snapshot_bytes"]) is int and 100<=row["snapshot_bytes"]<=schema["maximum_snapshot_bytes"]
                and type(row["applied_migrations"]) is int and type(row["latest_migration"]) is int
                and 0<=row["applied_migrations"]==row["latest_migration"]<=schema["maximum_migration"])
        selected["stores"][name]={"owner":owner,"integrity":"verified","snapshot_bytes":row["snapshot_bytes"],
                                 "applied_migrations":row["applied_migrations"],"latest_migration":row["latest_migration"]}
    for k in ("current_sequence","generation","retained_anchor","pending_recovery"):selected[k]=data[k]
    return {"target_id":event,"inventory":selected}
