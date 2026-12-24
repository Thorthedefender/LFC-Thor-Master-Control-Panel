"""Test-only owner device binding and short-lived proof-bound sessions, no management grant."""
from dataclasses import dataclass, field
from hashlib import sha256
import secrets
from threading import RLock
from time import time
from lfc_foundation.config import Config
from lfc_foundation.identity import OwnerTrust,OwnerIdentityValidator,IdentityError
from lfc_foundation.values import parse_id

CLIENTS={"windows":"lfc-owner-windows-api","android":"lfc-owner-android-api"}


class OwnerDenied(ValueError):
    pass


@dataclass(frozen=True)
class Device:
    actor: str
    client: str
    org: str
    event: str
    active: bool=True


@dataclass(frozen=True)
class Session:
    device: str
    actor: str
    subject: str=field(repr=False)
    issuer: str=field(repr=False)
    client: str
    org: str
    event: str
    expires: int


class OwnerSessions:
    """Explicit test issuer and configured owner/org/event binding. No unscoped defaults."""
    def __init__(self,config,policies,introspectors,directory,org,event,*,clock=time,capacity=64):
        if (type(config) is not Config or config.profile!="test" or type(policies) is not dict or type(introspectors) is not dict or set(policies)!=set(CLIENTS) or
                set(introspectors)!=set(CLIENTS) or type(capacity) is not int or not 1<=capacity<=256):
            raise OwnerDenied("Explicit isolated test owner context required")
        for client,policy in policies.items():
            if type(policy) is not OwnerTrust or policy.audience!=CLIENTS[client]:
                raise OwnerDenied("Exact native owner audience required")
        if policies["windows"].issuer!=policies["android"].issuer:raise OwnerDenied("Owner issuer mismatch")
        self.org,self.event=parse_id(org),parse_id(event)
        self.validators={c:OwnerIdentityValidator(p,introspectors[c],directory,clock=clock) for c,p in policies.items()}
        self.clock,self.capacity=clock,capacity
        self.devices={};self.sessions={};self.lock=RLock()

    def _proof(self,client,token,org,event,scope):
        if type(client) is not str or client not in CLIENTS or (org,event)!=(self.org,self.event):
            raise OwnerDenied("Owner client or target scope mismatch")
        try:p=self.validators[client].authenticate(token)
        except IdentityError as exc:raise OwnerDenied("Native owner proof denied") from exc
        if scope not in p.scopes:raise OwnerDenied("Owner scope missing")
        return p

    @staticmethod
    def _digest(secret):
        if type(secret) is not str or len(secret)!=43 or not secret.isascii():
            raise OwnerDenied("Invalid session")
        return sha256(secret.encode()).digest()

    def _device(self,device,p,client,org,event):
        parse_id(device)
        actual=self.devices.get(device)
        if actual!=Device(p.actor_id,client,org,event):
            raise OwnerDenied("Device scope or revocation denied")
        return actual

    def enroll(self,client,token,org,event,device):
        p=self._proof(client,token,org,event,"owner.device.enroll")
        if not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Fresh owner step-up required")
        parse_id(device);desired=Device(p.actor_id,client,org,event)
        with self.lock:
            current=self.devices.get(device)
            if current is not None and current!=desired:raise OwnerDenied("Device already bound or revoked")
            if current is None and len(self.devices)>=self.capacity:raise OwnerDenied("Device limit")
            self.devices[device]=desired
        return {"state":"enrolled"}

    def open(self,client,token,org,event,device):
        p=self._proof(client,token,org,event,"owner.status.read")
        now=int(self.clock())
        with self.lock:
            self._device(device,p,client,org,event)
            self.sessions={k:v for k,v in self.sessions.items() if v.expires>now}
            if len(self.sessions)>=self.capacity:raise OwnerDenied("Session limit")
            secret=secrets.token_urlsafe(32);digest=self._digest(secret)
            if digest in self.sessions:raise OwnerDenied("Session collision")
            expires=min(p.expires_at,now+300)
            self.sessions[digest]=Session(device,p.actor_id,p.subject,p.issuer,client,org,event,expires)
        return {"session":secret,"expires_at_epoch":expires}

    def _session(self,client,token,org,event,device,secret,scope):
        p=self._proof(client,token,org,event,scope)
        digest=self._digest(secret);now=int(self.clock())
        with self.lock:
            self._device(device,p,client,org,event)
            row=self.sessions.get(digest)
            expected=(device,p.actor_id,p.subject,p.issuer,client,org,event)
            if row is None or (row.device,row.actor,row.subject,row.issuer,row.client,row.org,row.event)!=expected or now>=row.expires:
                raise OwnerDenied("Owner session denied")
        return p,row,digest

    def status(self,client,token,org,event,device,secret):
        p,row,_=self._session(client,token,org,event,device,secret,"owner.status.read")
        return {"state":"verified","client":client,"owner_mfa":True,"org_id":org,"event_id":event,
                "device_id":device,"expires_at_epoch":min(p.expires_at,row.expires),"owner_operations_enabled":False}

    def step_up(self,client,token,org,event,device,secret):
        p,_,_=self._session(client,token,org,event,device,secret,"owner.action.preview")
        if not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Fresh owner step-up required")
        # Evidence only, not an execution approval token.
        return {"state":"fresh","auth_time_epoch":p.auth_time,"owner_operations_enabled":False}

    def require_server_action(self,client,token,org,event,device,secret,scope):
        if scope not in ("owner.server.preview","owner.server.approve","owner.server.execute","owner.server.diagnostics","owner.server.config-preview"):raise OwnerDenied("Unsupported action scope")
        p,row,_=self._session(client,token,org,event,device,secret,scope)
        return p,row

    def require_app_action(self,client,token,org,event,device,secret,scope):
        if scope not in ("owner.app.status","owner.app.preview","owner.app.approve","owner.app.execute"):raise OwnerDenied("Unsupported app scope")
        p,row,_=self._session(client,token,org,event,device,secret,scope)
        return p,row

    def require_db_action(self,client,token,org,event,device,secret,scope):
        if scope not in ("owner.db.status","owner.db.preview","owner.db.approve","owner.db.execute"):raise OwnerDenied("Unsupported db scope")
        p,row,_=self._session(client,token,org,event,device,secret,scope)
        return p,row

    def require_bench_check(self,client,token,org,event,device,secret,scope):
        if scope not in ("owner.bench-check.read","owner.bench-check.queue"):
            raise OwnerDenied("Unsupported bench check scope")
        p,row,_=self._session(client,token,org,event,device,secret,scope)
        return p,row

    def require_update_read(self,client,token,org,event,device,secret):
        _,row,_=self._session(client,token,org,event,device,secret,"owner.update.read")
        return row

    def require_report_read(self,client,token,org,event,device,secret):
        p,row,_=self._session(client,token,org,event,device,secret,"owner.update.reports")
        return p,row

    def require_store_inventory_read(self,client,token,org,event,device,secret):
        p,row,_=self._session(client,token,org,event,device,secret,"owner.db.inventory")
        return p,row

    def require_summary_read(self,client,token,org,event,device,secret):
        _,row,_=self._session(client,token,org,event,device,secret,"owner.summary.read")
        return row

    def require_target_read(self,client,token,org,event,device,secret):
        self._session(client,token,org,event,device,secret,"owner.target.read")

    def close(self,client,token,org,event,device,secret):
        _,_,digest=self._session(client,token,org,event,device,secret,"owner.status.read")
        with self.lock:self.sessions.pop(digest,None)
        return {"state":"closed"}

    def revoke(self,client,token,org,event,device,secret):
        p,_,_=self._session(client,token,org,event,device,secret,"owner.device.revoke")
        if not p.step_up_fresh(int(self.clock()),60):raise OwnerDenied("Fresh owner step-up required")
        with self.lock:
            self._device(device,p,client,org,event)
            self.devices[device]=Device(p.actor_id,client,org,event,False)
            self.sessions={k:v for k,v in self.sessions.items() if v.device!=device}
        return {"state":"revoked"}
