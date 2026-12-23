"""Local-only typed, proof-bound administration of explicitly registered test keys."""
from hashlib import sha256
from ipaddress import IPv6Address,IPv6Network
from pathlib import Path
from lfc_foundation.ecosystem.engine import protected_dir
import json
from lfc_foundation.identity.owner_device import OwnerDevice,OwnerDeviceGate
from lfc_foundation.connector import OwnerRequestProof
from lfc_foundation.values import parse_id,encode_canonical,decode_canonical
from ..targets.ledger import OperationLedger
from .sessions import CLIENTS,OwnerDenied,Device

ULA=IPv6Network("fc00::/7")
COMMANDS={"list":{"session"},"preview":{"session","operation_id","target_id","action"},
          "approve":{"session","operation_id","digest"},"execute":{"session","operation_id","digest"}}


class DeviceAdministration(OperationLedger):
    """Not an HTTP route; caller supplies actual observed peer and exact signed body."""
    def __init__(self,bound,root,candidates):
        self.bound=bound;self.sessions=bound.provider.sessions;self.generation=0
        self.candidates={};self.retired=set()
        keys={d.fingerprint for d in bound.inventory.values()}
        actors={d.actor_id for d in bound.inventory.values()}
        if len(actors)!=1 or type(candidates) is not tuple or len(candidates)>32:
            raise OwnerDenied("Explicit local candidate list required")
        for row in candidates:
            if (type(row) is not OwnerDevice or row.actor_id not in actors or IPv6Address(row.ipv6) not in ULA
                or row.device_id in bound.inventory or row.device_id in self.candidates or row.fingerprint in keys):
                raise OwnerDenied("Invalid local candidate")
            self.candidates[row.device_id]=row;keys.add(row.fingerprint)
        super().__init__(protected_dir(Path(root).absolute()),"owner-device-admin.sqlite3",clock=self.sessions.clock)
        # Registered key state is intentionally process-local in this fixture.
        # A prior operation log cannot silently repopulate revoked keys when the
        # adapter restarts with older operator inventory.
        if self.db.execute("SELECT 1 FROM operations LIMIT 1").fetchone():
            self.close()
            raise OwnerDenied("Prior device audit requires trusted inventory reconciliation")

    def _request(self,client,device,command,raw):
        parse_id(device)
        if client not in CLIENTS or command not in COMMANDS or type(raw) is not bytes or not 1<=len(raw)<=8192:
            raise OwnerDenied("Invalid device administration request")
        body=decode_canonical(raw)
        if type(body) is not dict or set(body)!=COMMANDS[command]:raise OwnerDenied("Invalid device administration fields")
        envelope={"client":client,"device":device,"org":self.sessions.org,"event":self.sessions.event,
                  "command":command,"body_sha256":sha256(raw).hexdigest()}
        return body,sha256(b"LFC-OWNER-LOCAL-DEVICE-ADMIN-V1\n"+encode_canonical(envelope)).hexdigest()

    def challenge(self,peer,token,client,device,command,raw):
        with self.bound._peer_lock:
            _,digest=self._request(client,device,command,raw)
            return self.bound.gates[client].start(device,peer,token,digest)

    def invoke(self,peer,token,client,device,command,raw,challenge_id,signature):
        with self.bound._peer_lock,self.lock,self.sessions.lock:
            body,digest=self._request(client,device,command,raw)
            proof=self.bound.gates[client].verify(challenge_id,peer,token,digest,signature)
            return self._dispatch_verified(proof,token,client,device,command,body)

    def _dispatch_verified(self,proof,token,client,device,command,body):
        """Shared local dispatch after exact signed proof, never an unbound API route."""
        with self.bound._peer_lock,self.lock,self.sessions.lock:
            if command not in COMMANDS or type(body) is not dict or set(body)!=COMMANDS[command]:
                raise OwnerDenied("Exact device administration fields required")
            p,row,_=self.sessions._session(client,token,self.sessions.org,self.sessions.event,device,body["session"],"owner.device.admin")
            if p.actor_id!=proof.actor_id or not p.step_up_fresh(int(self.clock()),60):
                raise OwnerDenied("Fresh registered owner required")
            if command=="list":return self.report(p.actor_id)
            if self.db.execute("SELECT 1 FROM operations WHERE state IN ('executing','unknown') LIMIT 1").fetchone():
                raise OwnerDenied("Uncertain device state requires local reconciliation")
            if command=="preview":return self.preview(p,row,body["operation_id"],body["target_id"],body["action"])
            if command=="approve":return self.approve(p,row,body["operation_id"],body["digest"])
            return self.execute(p,row,body["operation_id"],body["digest"])


    @staticmethod
    def _record(row):
        return {"device_id":row.device_id,"client":next(c for c,a in CLIENTS.items() if row.audience==a),
                "ipv6":row.ipv6,"spki_sha256":row.fingerprint}

    def report(self,actor):
        return {"generation":self.generation,"reconciliation_required":bool(self.db.execute("SELECT 1 FROM operations WHERE state IN ('executing','unknown') LIMIT 1").fetchone()),"registered":[self._record(d) for d in self.bound.inventory.values() if d.actor_id==actor],
                "candidates":[self._record(d) for d in self.candidates.values() if d.actor_id==actor]}

    def _plan(self,p,row,target,action):
        parse_id(target)
        if target==row.device or action not in ("add","remove"):raise OwnerDenied("Invalid device operation")
        source=self.candidates if action=="add" else self.bound.inventory
        device=source.get(target)
        if device is None or device.actor_id!=p.actor_id or target in self.retired:
            raise OwnerDenied("Device not approved or registered")
        if action=="add" and (target in self.sessions.devices or len(self.bound.inventory)>=64):
            raise OwnerDenied("Device cannot be reused or added")
        if action=="remove" and sum(d.audience==device.audience for d in self.bound.inventory.values())<=1:
            raise OwnerDenied("Keep one registered device per audience")
        return {"action":action,"device":self._record(device),"generation":self.generation}

    def _view(self,row):
        value=super()._view(row)
        value["plan"]=json.loads(value.pop("action"))
        value["before"]=json.loads(value["before"])
        if value["after"] is not None:value["after"]=json.loads(value["after"])
        return value

    def preview(self,p,row,op,target,action):
        parse_id(op)
        prior=self._get(op)
        if prior:
            if tuple(prior[1:7])!=(p.actor_id,row.client,row.device,row.org,row.event,target) or json.loads(prior[7])["action"]!=action:
                raise OwnerDenied("Conflicting operation")
            return self._view(prior)
        plan=self._plan(p,row,target,action);before=self.report(p.actor_id)
        now=int(self.clock());expiry=min(now+60,row.expires,p.expires_at)
        if expiry<=now:raise OwnerDenied("Expired")
        plan_text=encode_canonical(plan).decode();before_text=encode_canonical(before).decode()
        digest=sha256(encode_canonical({"operation_id":op,"actor":p.actor_id,"client":row.client,"device":row.device,
            "org":row.org,"event":row.event,"target":target,"plan":plan,"before":before,"expires":expiry})).hexdigest()
        self.db.execute("BEGIN IMMEDIATE")
        try:
            self.db.execute("INSERT INTO operations VALUES(?,?,?,?,?,?,?,?,?,?,?,'previewed',NULL,?)",
                (op,p.actor_id,row.client,row.device,row.org,row.event,target,plan_text,digest,expiry,before_text,now))
            self._event(op,"previewed");self.db.execute("COMMIT")
        except BaseException:self.db.execute("ROLLBACK");raise
        return self._view(self._get(op))

    def execute(self,p,row,op,digest):
        prior=self._bound(p,row,op,digest)
        if prior[11] in ("completed","failed","unknown"):return self._view(prior)
        if prior[11]!="approved" or int(self.clock())>=prior[9] or not p.step_up_fresh(int(self.clock()),60):
            raise OwnerDenied("Fresh exact approval required")
        plan=json.loads(prior[7]);target=prior[6]
        if encode_canonical(self.report(p.actor_id)).decode()!=prior[10]:
            self._transition(op,"failed");return self._view(self._get(op))
        if self._plan(p,row,target,plan["action"])!=plan:raise OwnerDenied("Device plan changed")
        self._transition(op,"executing")
        try:
            inventory=dict(self.bound.inventory)
            if plan["action"]=="add":inventory[target]=self.candidates[target]
            else:inventory.pop(target)
            # Construct all gates first; replacing gate set invalidates outstanding challenges.
            gates={c:OwnerDeviceGate(self.bound.config,self.sessions.validators[c],
                  [d for d in inventory.values() if d.audience==a]) for c,a in CLIENTS.items()}
            proof=OwnerRequestProof(gates)
            if plan["action"]=="remove":
                current=self.sessions.devices.get(target)
                if current is not None:
                    self.sessions.devices[target]=Device(current.actor,current.client,current.org,current.event,False)
                self.sessions.sessions={k:v for k,v in self.sessions.sessions.items() if v.device!=target}
                self.retired.add(target)
            else:self.candidates.pop(target)
            self.bound.inventory=inventory;self.bound.gates=gates;self.bound.proof=proof
            self.bound._peers={d.device_id:d.ipv6 for d in inventory.values()}
            self.generation+=1
            self._transition(op,"completed",encode_canonical({**self.report(p.actor_id),"reconciliation_required":False}).decode())
        except Exception:self._transition(op,"unknown")
        return self._view(self._get(op))
