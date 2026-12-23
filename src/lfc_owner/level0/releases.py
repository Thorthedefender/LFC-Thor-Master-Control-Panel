"""Read only independently trusted signed test releases and fixed production target lanes."""
from hashlib import sha256
from pathlib import Path

from lfc_foundation.ecosystem.compatibility import verify_service_runtime_pins
from lfc_foundation.ecosystem.manifest import MAX_MANIFEST, verify_release, verify_compatibility, verify_artifacts
from lfc_foundation.release.artifacts import read_artifact

TARGETS={
    "main-server":("foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared",
                   "staff-service","registration-service","owner-service"),
    "website":("website-service",),
    "staff-windows":("staff-windows",),
    "ordinary-android":("attendee-staff-android",),
}

class VerifiedRelease:
    """An independently supplied key and exact manifest lock, never a production release."""
    def __init__(self,root,key,host,*,clock,known_good=False):
        self.root=Path(root).absolute();self.key=key;self.host=host;self.clock=clock
        self.known_good=known_good
        self.digest=sha256(read_artifact(self.root,"manifest.json",MAX_MANIFEST)).hexdigest()
        self.read()

    def read(self):
        raw=read_artifact(self.root,"manifest.json",MAX_MANIFEST)
        if sha256(raw).hexdigest()!=self.digest:raise ValueError("Pinned promotion manifest changed")
        data=verify_release(raw,read_artifact(self.root,"manifest.ed25519",64),self.key,
            channel="bench-fixture-test",host_platform=self.host,clock=self.clock,known_good=self.known_good)
        verify_compatibility(read_artifact(self.root,"compatibility.json",MAX_MANIFEST),data)
        verify_artifacts(self.root,data);verify_service_runtime_pins(self.root,data)
        return data

    def projection(self,target,manifest):
        if target not in TARGETS:raise ValueError("Unknown independent promotion target")
        rows={row["id"]:row for row in manifest["artifacts"]}
        return {"release_id":manifest["release_id"],"manifest_sha256":self.digest,
                "sequence":manifest["sequence"],"lanes":{name:{k:rows[name][k] for k in ("version","sha256","dependencies")} for name in TARGETS[target]}}

def incompatible(vector):
    """Return target-specific exact dependency mismatches from an isolated installed vector."""
    all_lanes={name:row for target in vector.values() for name,row in target["lanes"].items()}
    return sorted(target for target,state in vector.items() if any(
        all_lanes.get(dep["id"],{}).get("sha256")!=dep["sha256"]
        for lane in state["lanes"].values() for dep in lane["dependencies"]))
