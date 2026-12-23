"""Exact Level 0 commands available only after the registered device proof."""
import json
import re
from importlib.resources import files
from lfc_foundation.connector.owner_requests import AuthorizedOwnerRequest
from lfc_foundation.values import decode_canonical
from .sessions import OwnerDenied
from .device_admin import DeviceAdministration
from ..level0.promotion import PromotionActions

COMMANDS={
    "device-admin-list":{"session"},
    "device-admin-preview":{"session","operation_id","target_id","action"},
    "device-admin-approve":{"session","operation_id","digest"},
    "device-admin-execute":{"session","operation_id","digest"},
    "promotion-list":{"session"},
    "promotion-preview":{"session","operation_id","target","direction"},
    "promotion-approve":{"session","operation_id","digest"},
    "promotion-execute":{"session","operation_id","digest"},
}
SCOPES={**{name:"owner.device.admin" for name in COMMANDS if name.startswith("device-admin-")},
        "promotion-list":"owner.app.status","promotion-preview":"owner.app.preview",
        "promotion-approve":"owner.app.approve","promotion-execute":"owner.app.execute"}
ID=r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"
ROUTE=re.compile(rf"/owner/v1/(windows|android)/orgs/({ID})/events/({ID})/devices/({ID})/({'|'.join(COMMANDS)})")

class BoundLevel0:
    def __init__(self,bound,devices=None,promotions=None):
        if devices is None and promotions is None:raise ValueError("Explicit test-only Level 0 adapters required")
        if devices is not None and (type(devices) is not DeviceAdministration or devices.bound is not bound):
            raise ValueError("Device administration must own this bound provider")
        if promotions is not None and (type(promotions) is not PromotionActions or
                (promotions.org,promotions.event)!=(bound.provider.sessions.org,bound.provider.sessions.event)):
            raise ValueError("Promotion event scope mismatch")
        contract=json.loads(files("lfc_owner.identity").joinpath("owner-level0-v1.json").read_text())
        expected={"schema_version":1,"profile":"test","bound_only":True,"operations_enabled":False,
                  "promotion_listing_fields":["candidate","compatible","installed","promote_eligible","rollback","rollback_eligible","target"],
                  "commands":{name:{"fields":sorted(fields),"scope":SCOPES[name]} for name,fields in COMMANDS.items()}}
        if contract!=expected:raise ValueError("Level 0 command contract mismatch")
        self.bound,self.devices,self.promotions=bound,devices,promotions

    def invoke(self,exact,token):
        if type(exact) is not AuthorizedOwnerRequest:raise OwnerDenied("Bound request proof required")
        match=ROUTE.fullmatch(exact.request.path)
        if not match:raise OwnerDenied("Level 0 command denied")
        client,org,event,device,command=match.groups()
        sessions=self.bound.provider.sessions
        if (org,event)!=(sessions.org,sessions.event):raise OwnerDenied("Level 0 event scope denied")
        body=decode_canonical(exact.request.body)
        if type(body) is not dict or set(body)!=COMMANDS[command]:raise OwnerDenied("Level 0 exact fields required")
        if command.startswith("device-admin-"):
            if self.devices is None:return 503,{"code":"UNAVAILABLE"}
            return 200,self.devices._dispatch_verified(exact.principal,token,client,device,command.removeprefix("device-admin-"),body)
        if self.promotions is None:return 503,{"code":"UNAVAILABLE"}
        p,row=sessions.require_app_action(client,token,org,event,device,body["session"],SCOPES[command])
        if p.actor_id!=exact.principal.actor_id:raise OwnerDenied("Promotion actor mismatch")
        if command=="promotion-list":return 200,self.promotions.listing(row)
        if not p.step_up_fresh(int(sessions.clock()),60):raise OwnerDenied("Fresh owner step-up required")
        if command=="promotion-preview":
            return 200,self.promotions.preview(p,row,body["operation_id"],body["target"],body["direction"])
        if command=="promotion-approve":return 200,self.promotions.approve(p,row,body["operation_id"],body["digest"])
        return 200,self.promotions.execute(p,row,body["operation_id"],body["digest"])
