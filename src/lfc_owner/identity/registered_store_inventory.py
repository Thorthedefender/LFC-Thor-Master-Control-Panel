"""Separately reviewed read-only TEST owning-store inventory; no database operation authority."""
from hashlib import sha256
from pathlib import Path
import re

from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy
from lfc_foundation.security import SecretValue,TlsClientPolicy
from lfc_foundation.values import decode_canonical
from .registered_login import need,private_root,read_private
from .registered_wake import config_snapshot,approved_ca
from .registered_reports import disjoint
from .store_inventory_validation import HASH,contract,validate

COMMAND="db-status"
VIEW="owning-stores"
SCOPE="owner.db.inventory"
ROUTE=re.compile(r"/owner/v1/(windows|android)/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/devices/([a-f0-9-]{36})/("+COMMAND+")")


def is_inventory_view(raw):
    if raw is None:return False
    value=decode_canonical(raw)
    return type(value) is dict and "inventory_view" in value


class RegisteredStoreInventory:
    def __init__(self,config,login,path,expected,status_path,report_path,store_path):
        from .registered_login import RegisteredOwnerLogin
        need(config.profile=="test" and type(login) is RegisteredOwnerLogin and type(expected) is str and HASH.fullmatch(expected))
        self.login=login;self.path=Path(path).absolute();private_root(self.path.parent)
        self.raw=read_private(self.path,4096);need(sha256(self.raw).hexdigest()==expected)
        data=decode_canonical(self.raw)
        fields={"schema_version","profile","org_id","event_id","owner_profile_sha256","bench_profile_sha256",
                "status_config_sha256","report_config_sha256","store_config_sha256","store_ca_sha256","host_binding_sha256"}
        need(type(data) is dict and set(data)==fields and type(data["schema_version"]) is int and data["schema_version"]==1
             and data["profile"]=="test" and (data["org_id"],data["event_id"],data["owner_profile_sha256"])==(login.org,login.event,login.profile_sha)
             and all(type(data[k]) is str and HASH.fullmatch(data[k]) for k in fields if k.endswith("_sha256")))
        self.data=data;self.schema=contract()
        self.status=config_snapshot(status_path,data["status_config_sha256"],"read_proof")
        self.report_config=config_snapshot(report_path,data["report_config_sha256"],"report_proof")
        self.store=config_snapshot(store_path,data["store_config_sha256"],"store_proof")
        self.configs=((self.status,"status_config_sha256","read_proof",None),
                      (self.report_config,"report_config_sha256","report_proof",None),
                      (self.store,"store_config_sha256","store_proof",data["store_ca_sha256"]))
        roots=(self.path.parent,login.root,*(c[0][0].parent for c in self.configs))
        need(all(disjoint(a,b) for i,a in enumerate(roots) for b in roots[i+1:]))
        self.client=ApiClient(HttpTransport(self.store[4],tls_policy=TlsClientPolicy(ca_file=self.store[5])),retry=RetryPolicy(attempts=1))
        self.recheck()

    def recheck(self):
        need(read_private(self.path,4096)==self.raw)
        values=[];keys=[]
        for original,pin,proof,cert_pin in self.configs:
            current=config_snapshot(original[0],self.data[pin],proof)
            need(current==original and current[2:4]==(self.login.org,self.login.event))
            values.append(current);keys.append(approved_ca(current[6],cert_pin))
        need(len(set(keys))==3 and len({c[4] for c in values})==3 and len({c[8] for c in values})==3)

    def inventory(self,session,target):
        need((session.org,session.event)==(self.login.org,self.login.event) and target==self.login.event)
        self.recheck()
        route=f"/internal/store-inventory/v1/orgs/{session.org}/events/{session.event}"
        try:
            envelope=self.client.request("GET",route,authorization="Bearer "+SecretValue(self.store[8]).reveal_text(),timeout=5).value
        except Exception:raise RuntimeError("TEST store inventory unavailable") from None
        self.recheck()
        return validate(envelope,session.org,session.event,self.data["bench_profile_sha256"],self.data["host_binding_sha256"],self.login.clock(),self.schema)
