"""Fixed, server-configured test targets; native clients cannot choose origin or filesystem path."""
from dataclasses import dataclass
from time import time
import re
from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
from lfc_foundation.security import TlsClientPolicy
from lfc_foundation.values import parse_id
from lfc_foundation.config import Config
from ..identity.sessions import OwnerDenied

KINDS={"server","application","database"}
FIELDS={"service","version","ready","profile","resource_sample"}
METRICS={"rss_kib","disk_free_bytes","storage_total_bytes"}


@dataclass(frozen=True)
class TargetSpec:
    id:str
    kind:str
    name:str
    expected_service:str
    expected_version:str
    org:str
    event:str
    origin:str
    tls:TlsClientPolicy
    compatible_versions:tuple=()

    def __post_init__(self):
        for v in (self.id,self.org,self.event):parse_id(v)
        if (self.kind not in KINDS or type(self.name) is not str or not 1<=len(self.name)<=80 or
                not self.name.isprintable() or not re.fullmatch(r"[a-zA-Z0-9-]{1,80}",self.expected_service) or
                not re.fullmatch(r"[a-zA-Z0-9.-]{1,80}",self.expected_version) or type(self.origin) is not str or
                not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",self.origin) or
                not 1<=int(self.origin.rsplit(":",1)[1])<=65535 or type(self.tls) is not TlsClientPolicy or
                type(self.compatible_versions) is not tuple or len(self.compatible_versions)>8 or
                any(type(v) is not str or not re.fullmatch(r"[a-zA-Z0-9.-]{1,80}",v) for v in self.compatible_versions)):

            raise ValueError("Invalid fixed synthetic target")


class TargetInventory:
    def __init__(self,config,targets,*,clock=time):
        if type(config) is not Config or config.profile!="test" or type(targets) is not tuple or not 1<=len(targets)<=16:
            raise ValueError("Synthetic target inventory required")
        self.targets={};self.clients={};self.clock=clock
        for target in targets:
            if type(target) is not TargetSpec or target.id in self.targets:raise ValueError("Duplicate or invalid target")
            self.targets[target.id]=target
            self.clients[target.id]=ApiClient(HttpTransport(target.origin,tls_policy=target.tls),retry=RetryPolicy(attempts=1))

    def listing(self,org,event):
        return {"targets":[{"target_id":t.id,"kind":t.kind,"name":t.name,"service":t.expected_service,
                            "expected_version":t.expected_version,"status":"not-probed",
                            **({"compatible_versions":[t.expected_version,*t.compatible_versions]} if t.compatible_versions else {})} for t in self.targets.values()
                           if (t.org,t.event)==(org,event)]}

    def status(self,org,event,target_id):
        parse_id(target_id)
        target=self.targets.get(target_id)
        if not target or (target.org,target.event)!=(org,event):raise OwnerDenied("Target scope denied")
        row={"target_id":target.id,"kind":target.kind,"name":target.name,"status":"unavailable","sampled_at_epoch":int(self.clock())}
        try:
            value=self.clients[target.id].request("GET","/healthz",timeout=2).value
            if (type(value) is not dict or set(value)!=FIELDS or value["service"]!=target.expected_service or
                    value["profile"]!="test" or type(value["ready"]) is not bool or type(value["version"]) is not str or
                    not re.fullmatch(r"[a-zA-Z0-9.-]{1,80}",value["version"])):
                return row
            metrics=value["resource_sample"]
            if (type(metrics) is not dict or set(metrics)!=METRICS or any(type(n) is not int or not 0<=n<=9007199254740991 for n in metrics.values()) or
                    metrics["disk_free_bytes"]>metrics["storage_total_bytes"]):
                return row
            compatible=value["version"] in (target.expected_version,*target.compatible_versions)
            row.update(status="incompatible" if not compatible else "ready" if value["ready"] else "not-ready",version=value["version"],compatible=compatible,
                       service=target.expected_service,resource_sample=metrics)
        except (CommunicationError,ValueError,RuntimeError,OSError):
            pass
        # no stale data, no automatically learned target, no arbitrary upstream fields
        return row
