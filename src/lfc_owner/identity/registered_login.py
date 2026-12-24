"""Locally provisioned synthetic owner login: stable device register, fresh MFA.

No remote enrollment, persistent bearer, real owner credential or public listener.
Every login consumes a device-signed challenge and one TOTP step.
"""
from base64 import b64encode,b64decode
from dataclasses import dataclass,field
from hashlib import sha256,sha1
from hmac import compare_digest,digest as hmac_digest
from ipaddress import IPv6Network,IPv6Address
from pathlib import Path
from secrets import token_bytes,token_hex
from time import time,monotonic
from threading import RLock
import os,re,sqlite3,stat,unicodedata,json
from importlib.resources import files

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from lfc_foundation.config import Config
from lfc_foundation.ecosystem.engine import sync_dir,write_new
from lfc_foundation.identity import OwnerTrust,OwnerBinding,OwnerTestIssuer
from lfc_foundation.identity.owner_device import OwnerDevice
from lfc_foundation.security import SecretValue
from lfc_foundation.values import encode_canonical,decode_canonical,parse_id
from .sessions import CLIENTS,OwnerSessions,OwnerDenied

ISSUER="https://owner-registered.synthetic.invalid"
ACR="urn:lfc:test:registered-owner-password-totp"
SCOPES="owner.status.read owner.device.enroll owner.update.read"
ULA=IPv6Network("fc00::/7")
MAX_TRIES=5
LOCK_SECONDS=120
CHALLENGE_SECONDS=60
HEX=re.compile(r"[a-f0-9]{64}")


def need(condition):
    if not condition:raise OwnerDenied("Registered synthetic owner login denied")


def password_bytes(secret):
    need(type(secret) is SecretValue)
    raw=unicodedata.normalize("NFC",secret.reveal_text())
    encoded=raw.encode("utf-8")
    need(15<=len(raw)<=128 and len(encoded)<=512 and
         raw.casefold() not in {"passwordpassword","123456789012345","letmeinletmeinletmein","qwertyqwertyqwerty"} and
         not any(unicodedata.category(c) in ("Cc","Cs") for c in raw))
    return encoded


def verifier(password,salt):
    return Argon2id(salt=salt,length=32,iterations=2,lanes=1,memory_cost=19456).derive(password)


def _otp(seed,step):
    mac=hmac_digest(seed,step.to_bytes(8,"big"),sha1)
    offset=mac[-1]&15
    return f"{(int.from_bytes(mac[offset:offset+4],'big')&0x7fffffff)%1000000:06d}"


def private_root(path,new=False):
    root=Path(path).absolute()
    module=Path(__file__).absolute()
    source_root=module.parents[3] if module.parents[2].name=="src" else module.parents[2].parent
    need(root!=source_root and root not in source_root.parents and source_root not in root.parents)
    need(root.parent.resolve(strict=True)==root.parent)
    if new:
        parent=root.parent.lstat()
        need(stat.S_ISDIR(parent.st_mode) and parent.st_uid==os.geteuid() and not parent.st_mode&0o022)
        need(not root.exists() and not root.is_symlink())
        root.mkdir(mode=0o700)
    need(root.resolve(strict=True)==root)
    info=root.lstat()
    need(stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode&0o077)
    return root


def private_file(path):
    info=path.lstat()
    need(stat.S_ISREG(info.st_mode) and info.st_uid==os.geteuid() and stat.S_IMODE(info.st_mode)==0o600 and info.st_nlink==1)
    return info


def read_private(path,limit):
    before=private_file(path)
    need(0<before.st_size<=limit)
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as stream:
        actual=os.fstat(stream.fileno());raw=stream.read(limit+1);after=os.fstat(stream.fileno())
    identity=lambda p:(p.st_dev,p.st_ino,p.st_mode,p.st_uid,p.st_nlink,p.st_size,p.st_mtime_ns,p.st_ctime_ns)
    need(identity(before)==identity(actual)==identity(after) and len(raw)==before.st_size)
    return raw


def profile_bytes(actor,subject,org,event,devices):
    for value in (actor,subject,org,event):parse_id(value)
    need(type(devices) in (list,tuple) and 2<=len(devices)<=32)
    entries=[];ids=set();keys=set();peers=set();clients=set()
    for row in devices:
        need(type(row) is OwnerDevice and row.actor_id==actor and IPv6Address(row.ipv6) in ULA)
        client=next((name for name,aud in CLIENTS.items() if aud==row.audience),None)
        need(client is not None and row.device_id not in ids and row.fingerprint not in keys and row.ipv6 not in peers)
        ids.add(row.device_id);keys.add(row.fingerprint);peers.add(row.ipv6);clients.add(client)
        entries.append({"client":client,"device":row.device_id,"ipv6":row.ipv6,
                        "spki_b64":b64encode(row.public_key_der).decode("ascii")})
    need(clients==set(CLIENTS))
    return encode_canonical({"schema_version":1,"profile":"test","actor":actor,"subject":subject,
                             "org":org,"event":event,"devices":sorted(entries,key=lambda e:e["device"])})


SCHEMA="""CREATE TABLE identity_state(
    id INTEGER PRIMARY KEY CHECK(id=1), profile_sha256 TEXT NOT NULL,
    salt BLOB NOT NULL CHECK(length(salt)=16), verifier BLOB NOT NULL CHECK(length(verifier)=32),
    mfa_sha256 TEXT NOT NULL, failures INTEGER NOT NULL CHECK(failures BETWEEN 0 AND 5),
    lock_until INTEGER NOT NULL CHECK(lock_until>=0), last_step INTEGER NOT NULL CHECK(last_step>=-1),
    last_clock INTEGER NOT NULL CHECK(last_clock>=0))"""


def initialize(root,actor,subject,org,event,devices,password,seed,*,confirm_test_only=False):
    """One explicit local synthetic provisioning operation; never overwrite."""
    need(confirm_test_only is True and type(seed) is SecretValue)
    raw=profile_bytes(actor,subject,org,event,devices)
    seed_bytes=seed.reveal_bytes();need(len(seed_bytes)==32)
    pw=password_bytes(password);salt=token_bytes(16);proof=verifier(pw,salt)
    root=private_root(root,new=True);profile_sha=sha256(raw).hexdigest()
    write_new(root/"profile.json",raw);write_new(root/"mfa-secret.bin",seed_bytes)
    db=root/"identity.sqlite3";write_new(db,b"")
    connection=sqlite3.connect(db)
    try:
        connection.execute(SCHEMA)
        connection.execute("INSERT INTO identity_state VALUES(1,?,?,?,?,0,0,-1,0)",
                           (profile_sha,salt,proof,sha256(seed_bytes).hexdigest()))
        connection.commit()
    finally:connection.close()
    sync_dir(root);sync_dir(root.parent)
    return profile_sha


@dataclass(frozen=True)
class Challenge:
    identifier:str
    message:bytes=field(repr=False)


@dataclass(frozen=True)
class Pending:
    device:OwnerDevice
    challenge:Challenge
    started:float
    deadline:float


@dataclass(frozen=True)
class Login:
    client:str
    token:str=field(repr=False)
    expires_at:int


def read_registered_profile(root,expected_profile_sha):
    root=private_root(root)
    raw=read_private(root/"profile.json",16384)
    need(type(expected_profile_sha) is str and sha256(raw).hexdigest()==expected_profile_sha)
    value=decode_canonical(raw)
    need(type(value) is dict and set(value)=={"schema_version","profile","actor","subject","org","event","devices"}
         and type(value["schema_version"]) is int and value["schema_version"]==1 and value["profile"]=="test"
         and type(value["devices"]) is list)
    records=[]
    for entry in value["devices"]:
        need(type(entry) is dict and set(entry)=={"client","device","ipv6","spki_b64"}
             and type(entry["client"]) is str and entry["client"] in CLIENTS and type(entry["spki_b64"]) is str
             and len(entry["spki_b64"])<=344)
        der=b64decode(entry["spki_b64"],validate=True)
        need(b64encode(der).decode("ascii")==entry["spki_b64"])
        records.append(OwnerDevice(entry["device"],value["actor"],CLIENTS[entry["client"]],entry["ipv6"],der))
    need(profile_bytes(value["actor"],value["subject"],value["org"],value["event"],records)==raw)
    return root,value,tuple(records)


class RegisteredOwnerLogin:
    """Local TEST owner login core; transport must supply observed socket peer."""

    def __init__(self,config,root,actor,subject,org,event,devices,expected_profile_sha,*,clock=time,tick=monotonic):
        need(type(config) is Config and config.profile=="test" and
             type(expected_profile_sha) is str and HEX.fullmatch(expected_profile_sha))
        self.root=private_root(root)
        self.profile=profile_bytes(actor,subject,org,event,devices)
        self.profile_sha=expected_profile_sha
        need(sha256(self.profile).hexdigest()==expected_profile_sha and
             read_private(self.root/"profile.json",16384)==self.profile)
        self.seed=read_private(self.root/"mfa-secret.bin",32);need(len(self.seed)==32)
        self.db=self.root/"identity.sqlite3";private_file(self.db)
        self.actor,self.subject,self.org,self.event=actor,subject,org,event
        self.clock,self.tick=clock,tick
        self.devices={d.device_id:d for d in devices}
        self.pending={};self.tokens={};self.lock=RLock();self.active=True
        self.wake_actions=None;self._wake_recheck=None
        self.diagnostics=None;self.reports=None;self.store_inventory=None
        contract=json.loads(files("lfc_owner.identity").joinpath("owner-registered-login-v1.json").read_text())
        need(contract=={"version":"1.0.0","profile":"test","issuer":ISSUER,"realm":"owner","client_audiences":CLIENTS,
            "route":"/owner-login/v1/{client}/devices/{device_id}/{command}",
            "challenge":{"fields":[],"response":["challenge_id","message_b64"],"expires_seconds":CHALLENGE_SECONDS,"domain":"LFC-REGISTERED-OWNER-LOGIN-V1"},
            "complete":{"fields":["challenge_id","signature_b64","password","otp"],"response":["client","access_token","expires_at","realm"],"access_seconds":300},
            "scopes":SCOPES.split(),"mfa":{"acr":ACR,"totp_digits":6,"totp_period_seconds":30},
            "persistent_bearer":False,"remote_device_enrollment":False,"production_authorized":False})
        self.policies={client:OwnerTrust(ISSUER,aud,ACR) for client,aud in CLIENTS.items()}
        self.issuers={client:OwnerTestIssuer(config,trust,clock=clock) for client,trust in self.policies.items()}
        self._check_db()
        self.sessions=OwnerSessions(config,self.policies,self.issuers,self,org,event,clock=clock)

    @classmethod
    def reopen(cls,config,root,expected_profile_sha,*,clock=time,tick=monotonic):
        root,value,records=read_registered_profile(root,expected_profile_sha)
        return cls(config,root,value["actor"],value["subject"],value["org"],value["event"],records,expected_profile_sha,clock=clock,tick=tick)

    def configure_diagnostics(self,diagnostics):
        from .registered_diagnostics import RegisteredDiagnostics
        with self.lock:
            need(self.active and self.diagnostics is None and not self.pending and not self.tokens
                 and type(diagnostics) is RegisteredDiagnostics and diagnostics.login is self)
            diagnostics.recheck()
            self.diagnostics=diagnostics

    def require_diagnostics(self):
        need(self.active and self.diagnostics is not None)
        self.diagnostics.recheck()

    def configure_reports(self,reports):
        from .registered_reports import RegisteredReports
        with self.lock:
            need(self.active and self.reports is None and not self.pending and not self.tokens
                 and type(reports) is RegisteredReports and reports.login is self)
            reports.recheck()
            self.reports=reports

    def require_reports(self):
        need(self.active and self.reports is not None)
        self.reports.recheck()

    def configure_store_inventory(self,inventory):
        from .registered_store_inventory import RegisteredStoreInventory
        with self.lock:
            need(self.active and self.store_inventory is None and not self.pending and not self.tokens
                 and type(inventory) is RegisteredStoreInventory and inventory.login is self)
            inventory.recheck()
            self.store_inventory=inventory

    def require_store_inventory(self):
        need(self.active and self.store_inventory is not None)
        self.store_inventory.recheck()

    def configure_wake(self,actions,recheck):
        from ..level0.wake_actions import BenchCheckActions
        with self.lock:
            need(self.active and self.wake_actions is None and not self.pending and not self.tokens
                 and type(actions) is BenchCheckActions and (actions.org,actions.event)==(self.org,self.event)
                 and callable(recheck))
            recheck()
            self.wake_actions=actions;self._wake_recheck=recheck

    def require_wake(self):
        need(self.active and self.wake_actions is not None and self._wake_recheck is not None)
        self._wake_recheck()

    def resolve(self,issuer,subject):
        if self.active and (issuer,subject)==(ISSUER,self.subject):
            try:
                private_file(self.db)
                need(read_private(self.root/"profile.json",16384)==self.profile and read_private(self.root/"mfa-secret.bin",32)==self.seed)
                return OwnerBinding(self.actor,True)
            except (OSError,ValueError):return None
        return None

    def _connect(self):
        need(0<private_file(self.db).st_size<=1024*1024)
        need(read_private(self.root/"profile.json",16384)==self.profile and
             read_private(self.root/"mfa-secret.bin",32)==self.seed)
        conn=sqlite3.connect(self.db,timeout=2,isolation_level=None)
        conn.execute("PRAGMA trusted_schema=OFF");conn.execute("PRAGMA foreign_keys=ON")
        return conn

    def _state(self,conn):
        schema=conn.execute("SELECT name,sql FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").fetchall()
        need(schema==[("identity_state",SCHEMA)])
        row=conn.execute("SELECT profile_sha256,salt,verifier,mfa_sha256,failures,lock_until,last_step,last_clock FROM identity_state WHERE id=1").fetchone()
        need(row is not None and row[0]==self.profile_sha and row[3]==sha256(self.seed).hexdigest())
        return row

    def _check_db(self):
        conn=self._connect()
        try:
            self._state(conn)
            need(conn.execute("PRAGMA integrity_check").fetchone()==("ok",))
        finally:conn.close()

    def _device(self,client,device,peer):
        need(type(client) is str and client in CLIENTS and type(device) is str and type(peer) is str)
        row=self.devices.get(device)
        need(row is not None and row.audience==CLIENTS[client] and row.ipv6==peer)
        return row

    def start(self,client,device,peer):
        row=self._device(client,device,peer)
        with self.lock:
            need(self.resolve(ISSUER,self.subject) is not None)
            now=self.tick();self.pending={k:v for k,v in self.pending.items() if v.deadline>now}
            identifier=token_hex(32)
            message=b"LFC-REGISTERED-OWNER-LOGIN-V1\n"+encode_canonical({
                "challenge":identifier,"scope_sha256":self.profile_sha,"device":row.device_id,
                "audience":row.audience,"peer_ipv6":row.ipv6,"spki_sha256":row.fingerprint})
            challenge=Challenge(identifier,message)
            # At most one pending one-use challenge per registered device.
            self.pending[device]=Pending(row,challenge,now,now+CHALLENGE_SECONDS)
            return challenge

    def _mfa(self,password,otp):
        pw=password_bytes(password)
        need(type(otp) is str and re.fullmatch(r"[0-9]{6}",otp))
        now=int(self.clock());need(30<=now<=2**53-1-LOCK_SECONDS)
        conn=self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            _,salt,expected,_,failures,locked,last_step,last_clock=self._state(conn)
            if now<last_clock or now<locked:
                conn.rollback();return False
            step=now//30
            matches=[s for s in (step,step-1) if compare_digest(_otp(self.seed,s),otp)]
            allowed=compare_digest(verifier(pw,salt),expected) and len(matches)==1 and matches[0]>last_step
            if allowed:
                conn.execute("UPDATE identity_state SET failures=0,lock_until=0,last_step=?,last_clock=? WHERE id=1",(matches[0],now))
            else:
                failures=(0 if locked else failures)+1
                lock_until=now+LOCK_SECONDS if failures>=MAX_TRIES else 0
                conn.execute("UPDATE identity_state SET failures=?,lock_until=?,last_clock=? WHERE id=1",(min(failures,MAX_TRIES),lock_until,now))
            conn.commit();return allowed
        finally:conn.close()

    def login(self,client,device,peer,identifier,signature,password,otp):
        row=self._device(client,device,peer)
        need(type(identifier) is str and HEX.fullmatch(identifier) and type(signature) is bytes and 1<=len(signature)<=80)
        with self.lock:
            pending=self.pending.pop(device,None)
            need(pending is not None and pending.device==row and pending.challenge.identifier==identifier and pending.started<=self.tick()<pending.deadline and self.active)
            key=serialization.load_der_public_key(row.public_key_der)
            try:key.verify(signature,pending.challenge.message,ec.ECDSA(hashes.SHA256()))
            except (InvalidSignature,ValueError):raise OwnerDenied("Registered synthetic owner login denied") from None
            scopes=SCOPES
            if self.wake_actions is not None:
                self.require_wake()
                from .registered_wake import SCOPES as WAKE_SCOPES
                scopes+=" "+" ".join(WAKE_SCOPES)
            if self.diagnostics is not None:
                self.require_diagnostics()
                from .registered_diagnostics import SCOPE as DIAGNOSTICS_SCOPE
                scopes+=" "+DIAGNOSTICS_SCOPE
            if self.reports is not None:
                self.require_reports()
                from .registered_reports import SCOPE as REPORT_SCOPE
                scopes+=" "+REPORT_SCOPE
            if self.store_inventory is not None:
                self.require_store_inventory()
                from .registered_store_inventory import SCOPE as INVENTORY_SCOPE
                scopes+=" "+INVENTORY_SCOPE
            need(self._mfa(password,otp))
            token=self.issuers[client].issue(self.subject,scopes)
            claim=self.issuers[client].inspect(token)
            need(claim.get("active") is True)
            now,expires=claim["iat"],claim["exp"]
            self.tokens={k:v for k,v in self.tokens.items() if v[2]>now}
            self.tokens[sha256(token.encode("ascii")).hexdigest()]=(client,device,expires)
            return Login(client,token,expires)

    def authorize_token(self,client,device,peer,token):
        self._device(client,device,peer)
        need(type(token) is str and re.fullmatch(r"[A-Za-z0-9_-]{43}",token))
        with self.lock:
            record=self.tokens.get(sha256(token.encode("ascii")).hexdigest())
            need(self.active and record is not None and record[:2]==(client,device) and int(self.clock())<record[2])
            self.sessions.validators[client].authenticate(token)

    def revoke_token(self,client,token):
        with self.lock:
            self.tokens.pop(sha256(token.encode("ascii")).hexdigest(),None)
            self.issuers[client].revoke(token)

    def close(self):
        with self.lock:self.active=False;self.pending.clear();self.tokens.clear()
