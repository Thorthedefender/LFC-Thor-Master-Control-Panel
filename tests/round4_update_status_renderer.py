"""Offline parity for the actual Windows/Android read-only status entry points.

Usage: python tests/round4_update_status_renderer.py WINDOWS_PORTABLE JAVA_CLASSES
The inputs are locally compiled portability witnesses, not signed artifacts.
Only validate-update-json is invoked, with disposable JSON fixtures and no network.
"""
from copy import deepcopy
from pathlib import Path
import json
import subprocess
import sys
import tempfile

ORG = "11111111-1111-4111-8111-111111111111"
EVENT = "22222222-2222-4222-8222-222222222222"
LANES = ("foundation-core", "foundation-shared", "foundation-legacy-core",
         "foundation-legacy-shared", "staff-service", "registration-service",
         "website-service", "owner-service", "staff-windows",
         "attendee-staff-android", "owner-windows", "owner-android")

def envelope():
    return {"contract_version": "1.0.0", "profile": "test", "org_id": ORG,
            "event_id": EVENT, "sampled_at_epoch": 100,
            "update": {"schema_version": 1, "profile": "test",
                       "status": "available", "channel": "bench-fixture-test",
                       "host_platform": "linux-armv7-cpython313",
                       "current": {"sequence": 9, "release_id": "33333333-3333-4333-8333-333333333333",
                                   "components": {lane: "0.1.0-dev.9" for lane in LANES}},
                       "pending": None, "highwater": 9, "blocked": False,
                       "journal_result": "activated", "live_health_verified": False}}

def unavailable(status):
    v = envelope()
    v["update"].update(status=status, channel=None, host_platform=None, current=None,
                       pending=None, highwater=None, blocked=None, journal_result=None)
    return v

def cases():
    base = envelope()
    yield ("available", base, ("Status: available", "Observation age: 0 s",
           "Committed sequence 9", "Live health: not independently verified.",
           "No installation action."), ())
    old = deepcopy(base); old["sampled_at_epoch"] = 72
    yield ("sample age", old, ("Observation age: 28 s",), ())
    future = deepcopy(base); future["sampled_at_epoch"] = 103
    yield ("tolerated clock skew", future, ("Observation clock offset: +3 s",), ("Observation age: -",))
    busy = unavailable("busy")
    yield ("busy", busy, ("Status: busy", "Observation age: 0 s", "No cached release shown.",
           "Host observation temporarily busy.", "Live health: not independently verified."), ("Committed sequence", "Highwater:"))
    missing = unavailable("unavailable")
    yield ("unavailable", missing, ("Status: unavailable", "Host observation unavailable.",
           "No cached release shown.", "Live health: not independently verified."), ("Committed sequence", "Highwater:"))
    rolled = deepcopy(base); rolled["update"]["current"]["sequence"] = 8
    rolled["update"]["journal_result"] = "rollback-verified"
    yield ("rollback", rolled, ("Committed sequence 8", "Highwater: 9",
           "Highwater ahead of committed sequence; no newer committed release shown.",
           "Live health: not independently verified."), ())
    activating = deepcopy(rolled)
    activating["update"].update(journal_result="activating",
                                pending=deepcopy(base["update"]["current"]))
    yield ("activating", activating, ("Committed sequence 8", "Pending sequence 9"),
           ("no newer committed release shown",))
    for label, change in (("too old", {"sampled_at_epoch": 69}),
                          ("future beyond tolerance", {"sampled_at_epoch": 106}),
                          ("other event", {"event_id": ORG}),
                          ("unexpected envelope data", {"private_path": "SYNTHETIC-MARKER"})):
        v = deepcopy(base); v.update(change); yield (label, v, None, ())
    for label, change in (("claimed health", {"live_health_verified": True}),
                          ("busy with release", {"status": "busy"}),
                          ("unavailable with release", {"status": "unavailable"}),
                          ("inconsistent highwater", {"highwater": 8}),
                          ("inconsistent pending", {"pending": base["update"]["current"]}),
                          ("unknown state", {"status": "SYNTHETIC-MARKER"})):
        v = deepcopy(base); v["update"].update(change); yield (label, v, None, ())

def main():
    windows, classes = map(lambda s: str(Path(s).resolve()), sys.argv[1:3])
    commands = ([windows], ["java", "-cp", classes, "lfc.owner.android.PortableMain"])
    failed = []; count = 0; parity = 0
    with tempfile.TemporaryDirectory(prefix="lfc-r4-status-renderer-") as tmp:
        fixture = Path(tmp) / "fixture.json"
        for name, payload, required, forbidden in cases():
            fixture.write_text(json.dumps(payload), encoding="utf-8")
            rendered = []
            for lane, command in zip(("windows", "android"), commands):
                count += 1
                r = subprocess.run([*command, "validate-update-json", str(fixture), ORG, EVENT],
                                   text=True, capture_output=True, timeout=10)
                if required is None:
                    ok = r.returncode == 2 and not r.stdout and "SYNTHETIC-MARKER" not in r.stderr
                else:
                    ok = r.returncode == 0 and all(s in r.stdout for s in required) and not any(s in r.stdout for s in forbidden)
                if not ok:
                    failed.append(f"{lane}: {name}")
                if required is not None and r.returncode == 0:
                    rendered.append(r.stdout.removesuffix("\n"))  # Java's CLI prints a final newline.
            if required is not None:
                parity += 1
                if len(rendered) != 2 or rendered[0] != rendered[1]:
                    failed.append(f"parity: {name}")
    print(f"{count+parity-len(failed)}/{count+parity} portable read-only renderer and parity checks passed")
    if failed:
        print("Failed: " + ", ".join(failed))
        return 1
    return 0

if __name__ == "__main__":
    raise SystemExit(main())
