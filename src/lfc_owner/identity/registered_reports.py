"""Separate locally reviewed registered TEST report capability, no operations."""
from hashlib import sha256
from pathlib import Path

from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy
from lfc_foundation.security import SecretValue,TlsClientPolicy
from lfc_foundation.values import decode_canonical
from .registered_login import need,private_root,read_private
from .registered_wake import config_snapshot,approved_ca
from ..updates.reports_validation import contract,validate,HASH

COMMAND="update-status"
VIEW="recent-outcomes"
SCOPE="owner.update.reports"

def is_report_view(raw):
    if raw is None:return False
    value=decode_canonical(raw)
    return type(value) is dict and "report_view" in value

def disjoint(a,b):return a!=b and a not in b.parents and b not in a.parents

class RegisteredReports:
    def __init__(self,config,login,path,expected,status_path,report_path):
        from .registered_login import RegisteredOwnerLogin
        need(config.profile=="test" and type(login) is RegisteredOwnerLogin and type(expected) is str and HASH.fullmatch(expected))
        self.login=login;self.path=Path(path).absolute();self.expected=expected
        private_root(self.path.parent)
        self.raw=read_private(self.path,4096);need(sha256(self.raw).hexdigest()==expected)
        data=decode_canonical(self.raw)
        fields={"schema_version","profile","org_id","event_id","owner_profile_sha256","bench_profile_sha256",
                "status_config_sha256","report_config_sha256","report_ca_sha256","host_binding_sha256"}
        need(type(data) is dict and set(data)==fields and type(data["schema_version"]) is int and data["schema_version"]==1
             and data["profile"]=="test" and (data["org_id"],data["event_id"],data["owner_profile_sha256"])==(login.org,login.event,login.profile_sha)
             and all(type(data[k]) is str and HASH.fullmatch(data[k]) for k in fields if k.endswith("_sha256")))
        self.data=data;self.schema=contract()
        self.status=config_snapshot(status_path,data["status_config_sha256"],"read_proof")
        self.report_config=config_snapshot(report_path,data["report_config_sha256"],"report_proof")
        status,report=self.status,self.report_config
        roots=(self.path.parent,login.root,status[0].parent,report[0].parent)
        need(all(disjoint(a,b) for i,a in enumerate(roots) for b in roots[i+1:])
             and status[2:4]==report[2:4]==(login.org,login.event) and status[4]!=report[4]
             and status[8]!=report[8] and approved_ca(status[6])!=approved_ca(report[6],data["report_ca_sha256"]))
        self.client=ApiClient(HttpTransport(report[4],tls_policy=TlsClientPolicy(ca_file=report[5])),retry=RetryPolicy(attempts=1))
        self.recheck()

    def recheck(self):
        need(read_private(self.path,4096)==self.raw
             and config_snapshot(self.status[0],self.data["status_config_sha256"],"read_proof")==self.status
             and config_snapshot(self.report_config[0],self.data["report_config_sha256"],"report_proof")==self.report_config
             and approved_ca(self.status[6])!=approved_ca(self.report_config[6],self.data["report_ca_sha256"]))

    def report(self,session,target):
        need((session.org,session.event)==(self.login.org,self.login.event) and target==self.login.event)
        self.recheck()
        route=f"/internal/update-reports/v1/orgs/{session.org}/events/{session.event}"
        try:
            envelope=self.client.request("GET",route,authorization="Bearer "+SecretValue(self.report_config[8]).reveal_text(),timeout=2).value
        except Exception:raise RuntimeError("TEST reports unavailable") from None
        self.recheck()
        return validate(envelope,session.org,session.event,self.data["bench_profile_sha256"],
                        self.data["host_binding_sha256"],self.login.clock(),self.schema)
