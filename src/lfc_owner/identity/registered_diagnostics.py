"""Explicit locally reviewed TEST host sample for the registered owner mode.

Only the approved host binding and fixed OS-visible metrics, not worker
health, DB contents, files, process enumeration or management authority.
"""
from hashlib import sha256
from importlib.resources import files
from pathlib import Path
import json
import platform
import re
import sys

from lfc_foundation.values import decode_canonical
from ..targets.host_sample import sample_host
from .registered_login import need,private_root,read_private
from .registered_wake import config_snapshot,approved_ca

SCOPE="owner.server.diagnostics"
COMMAND="server-diagnostics"
ROUTE=re.compile(r"/owner/v1/(windows|android)/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/devices/([a-f0-9-]{36})/("+COMMAND+")")
SHA=re.compile(r"[a-f0-9]{64}")
FIELDS={"schema_version","profile","org_id","event_id","owner_profile_sha256","status_config_sha256",
        "status_ca_sha256","host_root","host_binding_sha256"}
BINDING={"schema_version","profile","host","host_root","cache_root","trusted_key_sha256","runtime_root","bootstrap_manifest_sha256"}


def _disjoint(a,b):return a!=b and a not in b.parents and b not in a.parents


class RegisteredDiagnostics:
    def __init__(self,config,login,path,expected,status_path):
        from .registered_login import RegisteredOwnerLogin
        need(config.profile=="test" and type(login) is RegisteredOwnerLogin and type(expected) is str and SHA.fullmatch(expected))
        contract=json.loads(files("lfc_owner.identity").joinpath("owner-registered-diagnostics-v1.json").read_text())
        need(contract=={"schema_version":1,"profile":"test","bound_only":True,"command":COMMAND,
            "scope":SCOPE,"fields":["session","target_id"],"target_id":"registered_event_id",
            "response_fields":["target_id","host_sample","worker_health_verified"],
            "worker_health_verified":False,"operations_enabled":False,"production_authorized":False})
        self.login=login;self.path=Path(path).absolute();self.expected=expected
        private_root(self.path.parent)
        need(_disjoint(self.path.parent,login.root))
        raw=read_private(self.path,4096)
        need(sha256(raw).hexdigest()==expected)
        data=decode_canonical(raw)
        need(type(data) is dict and set(data)==FIELDS and type(data["schema_version"]) is int and data["schema_version"]==1
             and data["profile"]=="test" and (data["org_id"],data["event_id"],data["owner_profile_sha256"])==(login.org,login.event,login.profile_sha)
             and all(type(data[k]) is str and SHA.fullmatch(data[k]) for k in ("host_binding_sha256","status_config_sha256","status_ca_sha256"))
             and type(data["host_root"]) is str)
        self.raw=raw;self.data=data
        self.root=private_root(data["host_root"])
        need(str(self.root)==data["host_root"] and _disjoint(self.root,login.root) and _disjoint(self.root,self.path.parent))
        self.status_path=Path(status_path).absolute()
        self.status=config_snapshot(self.status_path,data["status_config_sha256"],"read_proof")
        need(self.status[2:4]==(login.org,login.event) and _disjoint(self.status_path.parent,self.root)
             and _disjoint(self.status_path.parent,self.path.parent) and _disjoint(self.status_path.parent,login.root))
        self.status_spki=approved_ca(self.status[6],data["status_ca_sha256"])
        self.marker=self._binding()
        self.root_identity=self._identity()
        self.recheck()

    def _identity(self):
        info=private_root(self.root).lstat()
        return info.st_dev,info.st_ino

    def _binding(self):
        raw=read_private(self.root/"host-binding.json",4096)
        need(sha256(raw).hexdigest()==self.data["host_binding_sha256"])
        marker=decode_canonical(raw)
        arch={"armv7l":"armv7","x86_64":"x86_64"}.get(platform.machine())
        platform_id=f"linux-{arch}-cpython{sys.version_info.major}{sys.version_info.minor}"
        need(type(marker) is dict and set(marker)==BINDING and type(marker["schema_version"]) is int and marker["schema_version"]==1
             and marker["profile"]=="test" and marker["host_root"]==str(self.root) and platform.system()=="Linux"
             and platform_id in ("linux-x86_64-cpython312","linux-armv7-cpython313")
             and marker["host"]==platform_id
             and all(type(marker[k]) is str and SHA.fullmatch(marker[k]) for k in ("trusted_key_sha256","bootstrap_manifest_sha256")))
        # Only marker bytes are read, never paths from a request or journal.
        for name in ("cache_root","runtime_root"):
            need(type(marker[name]) is str and Path(marker[name]).is_absolute() and _disjoint(Path(marker[name]),self.root))
        need(_disjoint(Path(marker["cache_root"]),Path(marker["runtime_root"])))
        return raw

    def recheck(self):
        private_root(self.path.parent)
        need(read_private(self.path,4096)==self.raw and self._identity()==self.root_identity
             and self._binding()==self.marker
             and config_snapshot(self.status_path,self.data["status_config_sha256"],"read_proof")==self.status
             and approved_ca(self.status[6],self.data["status_ca_sha256"])==self.status_spki)

    def report(self,session,target):
        need((session.org,session.event)==(self.login.org,self.login.event) and target==self.login.event)
        self.recheck()
        sample=sample_host(self.root,session.org,session.event,clock=self.login.clock)
        self.recheck()
        return {"target_id":target,"host_sample":sample,"worker_health_verified":False}
