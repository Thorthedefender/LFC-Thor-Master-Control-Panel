"""Strict redacted response contract; never pass unvalidated host data to clients."""
from importlib.resources import files
from hashlib import sha256
import json,re
from lfc_foundation.values import parse_id

_CONTRACT_HASH="099b18309b3d62c603e8a8dc44a482a71287801658b40c0afbf9cb2481dfd374"
_LANES=frozenset(("foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared",
                  "staff-service","registration-service","website-service","owner-service","staff-windows",
                  "attendee-staff-android","owner-windows","owner-android"))
_VERSION=re.compile(r"0\.1\.0-dev\.(?:0|[1-9][0-9]{0,5})")
_CHANNELS=("development-test","bench-fixture-test")
_HOSTS=("linux-x86_64-cpython312","linux-armv7-cpython312","linux-aarch64-cpython312","linux-armv7-cpython313")


def contract():
    raw=files("lfc_owner.updates").joinpath("foundation-status-v1.json").read_bytes()
    if sha256(raw).hexdigest()!=_CONTRACT_HASH:
        raise ValueError("Exact update provider contract pin required")
    return json.loads(raw)


def _fields(obj,names):
    if type(obj) is not dict or set(obj)!=set(names):
        raise ValueError("Update status fields invalid")


def _release(row,schema):
    if row is None:return
    _fields(row,schema["release_fields"])
    parse_id(row["release_id"])
    if type(row["sequence"]) is not int or not 1<=row["sequence"]<=2147483647:
        raise ValueError("Update release sequence invalid")
    _fields(row["components"],_LANES)
    if any(type(v) is not str or not _VERSION.fullmatch(v) for v in row["components"].values()):
        raise ValueError("Update version invalid")


def validate_envelope(envelope,org,event,now,schema):
    _fields(envelope,schema["response_fields"])
    if ((envelope["org_id"],envelope["event_id"])!=(org,event) or
            envelope["contract_version"]!=schema["contract_version"] or envelope["profile"]!="test" or
            type(envelope["sampled_at_epoch"]) is not int or not -5<=now-envelope["sampled_at_epoch"]<=30):
        raise ValueError("Update status scope/version/freshness invalid")
    row=envelope["update"]
    _fields(row,schema["update_fields"])
    if (type(row["schema_version"]) is not int or row["schema_version"]!=1 or row["profile"]!="test" or
            row["live_health_verified"] is not False or row["status"] not in schema["statuses"]):
        raise ValueError("Update status invalid")
    if row["status"]!="available":
        if any(row[k] is not None for k in ("channel","host_platform","current","pending","highwater","blocked","journal_result")):
            raise ValueError("Unavailable snapshot must have no stale data")
        return envelope
    if (row["channel"] not in _CHANNELS or row["host_platform"] not in _HOSTS or
            type(row["highwater"]) is not int or not 0<=row["highwater"]<=2147483647 or
            type(row["blocked"]) is not bool or row["journal_result"] not in schema["journal_results"]):
        raise ValueError("Update journal status invalid")
    current,pending=row["current"],row["pending"]
    _release(current,schema);_release(pending,schema)
    committed=current["sequence"] if current else 0
    highwater,result=row["highwater"],row["journal_result"]
    if (committed>highwater or (pending and not committed<pending["sequence"]==highwater) or
            (pending is not None)!=(result=="activating") or
            row["blocked"]!=(result=="manual-recovery-required") or
            (result=="not-started" and (highwater or current)) or
            (result=="activated" and (not current or committed!=highwater))):
        raise ValueError("Inconsistent update state")
    return envelope
