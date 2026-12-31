"""Exact owning Staff/Registration API pins and explicit independent service credentials."""
from hashlib import sha256
from importlib.resources import files
from pathlib import Path
from time import time
import json,os,re,stat
from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy,CommunicationError
from lfc_foundation.contracts import compile_contract,validate_payload,negotiate
from lfc_foundation.security import TlsClientPolicy,FileSecrets,SecretRef,SecretValue
from lfc_foundation.values import parse_id,parse_timestamp
from ..identity.sessions import OwnerDenied

PROVIDERS=("LFC-Staff-System","LFC-Reg-System")
PACKAGE=files("lfc_owner.summary")


def _fresh_at(data,observed_at):
    return -5<=observed_at-parse_timestamp(data["as_of"]).timestamp()<=30


class OwnerSummaryClient:
    def __init__(self,provider,origin,tls,supplier,*,clock=time):
        if provider not in PROVIDERS or type(origin) is not str or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",origin) or not 1<=int(origin.rsplit(":",1)[1])<=65535 or type(tls) is not TlsClientPolicy or not callable(supplier):
            raise ValueError("Explicit summary test provider required")
        self.pin=json.loads(PACKAGE.joinpath("provider-pins.json").read_text())[provider]
        raw=PACKAGE.joinpath(self.pin["contract"]).read_bytes()
        if sha256(raw).hexdigest()!=self.pin["contract_sha256"]:raise ValueError("Summary contract pin mismatch")
        self.contract=compile_contract(json.loads(raw))
        if self.contract.provider!=provider or not negotiate(self.contract,major=1,tested_versions=["1.0.0"],required_capabilities=[self.pin["capability"]])["compatible"]:
            raise ValueError("Summary contract not compatible")
        self.client=ApiClient(HttpTransport(origin,tls_policy=tls),retry=RetryPolicy(attempts=1))
        self.provider,self.supplier,self.clock=provider,supplier,clock

    def fetch(self,org,event):
        token=self.supplier()
        if type(token) is not SecretValue:raise ValueError("Separate summary service proof required")
        result=self.client.request("GET",f"/internal/owner-summary/v1/orgs/{org}/events/{event}",authorization="Bearer "+token.reveal_text(),timeout=2).value
        validate_payload(self.contract.operation("getOwnerSummary").responses["200"],result)
        if (result["provider"],result["provider_version"],result["contract_version"],result["org_id"],result["event_id"])!=(self.provider,self.pin["version"],"1.0.0",org,event):
            raise ValueError("Summary scope/version mismatch")
        if not _fresh_at(result,self.clock()):raise ValueError("Stale summary")
        if self.provider=="LFC-Reg-System":
            if not result["synthetic_only"] or result["checked_in"]>result["badge_count"] or result["finance"]["captured_minor"]-result["finance"]["refunded_minor"]!=result["finance"]["net_minor"]:
                raise ValueError("Inconsistent Reg summary")
            f=result["finance"]
            if f["reconciled"]!=(f["mismatch_count"]==0 and f["pending_count"]==0 and f["pending_refund_count"]==0):raise ValueError("Inconsistent reconciliation")
        return result


class SummaryGateway:
    def __init__(self,org,event,clients,*,clock=time):
        self.org,self.event=parse_id(org),parse_id(event);self.clock=clock
        if type(clients) is not dict or set(clients)!=set(PROVIDERS) or any(type(c) is not OwnerSummaryClient or c.provider!=p for p,c in clients.items()):raise ValueError("Exact two owning summary lanes required")
        self.clients=clients

    def report(self,session):
        if (session.org,session.event)!=(self.org,self.event):raise OwnerDenied("Summary scope denied")
        sections={}
        for provider in PROVIDERS:
            try:sections[provider]={"status":"ready","data":self.clients[provider].fetch(self.org,self.event)}
            except (CommunicationError,ValueError,RuntimeError,OSError):sections[provider]={"status":"unavailable"}
        # Both independently verified reads must still be fresh at the
        # same aggregate observation time; a later provider can take time.
        observed_at=self.clock()
        for provider,section in sections.items():
            if section["status"]=="ready" and not _fresh_at(section["data"],observed_at):
                sections[provider]={"status":"unavailable"}
        staff,reg=(sections[p] for p in PROVIDERS);both=staff["status"]==reg["status"]=="ready"
        aligned=(staff["data"]["event_revision"]==reg["data"]["reference_revision"] and staff["data"]["event_state"]==reg["data"]["reference_state"]) if both else None
        status="ready" if both and aligned else "partial" if any(x["status"]=="ready" for x in sections.values()) else "unavailable"
        return {"org_id":self.org,"event_id":self.event,"status":status,"reference_aligned":aligned,"sampled_at_epoch":int(observed_at),"providers":sections}


def load_fixture_config(path):
    path=Path(path).absolute();info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or info.st_size>8192:raise ValueError("Protected fixture configuration required")
    raw=json.loads(path.read_text())
    if type(raw) is not dict or set(raw)!={"org_id","event_id","ca_file","staff_origin","reg_origin","staff_proof","reg_proof"}:raise ValueError("Exact summary fixture fields")
    names=[raw["ca_file"],raw["staff_proof"],raw["reg_proof"]]
    if any(type(n) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,100}",n) for n in names) or len(set(names))!=3:raise ValueError("Fixed local fixture filenames only")
    root=path.parent;secret=FileSecrets(root,names[1:]);tls=TlsClientPolicy(ca_file=root/names[0])
    def supplier(name):return lambda:secret.resolve(SecretRef("file",name))
    clients={provider:OwnerSummaryClient(provider,raw[key+"_origin"],tls,supplier(raw[key+"_proof"])) for provider,key in zip(PROVIDERS,("staff","reg"))}
    return SummaryGateway(raw["org_id"],raw["event_id"],clients)
