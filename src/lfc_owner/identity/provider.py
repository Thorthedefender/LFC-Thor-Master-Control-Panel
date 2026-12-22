"""Narrow synthetic owner identity and registered disposable target commands."""
import re,json
from importlib.resources import files
from .sessions import OwnerSessions,OwnerDenied,CLIENTS
from ..targets.inventory import TargetInventory
from ..targets.actions import ServerActions

ROUTE=re.compile(r"/owner/v1/(windows|android)/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/devices/([a-f0-9-]{36})/(enroll|session-open|session-status|step-up|session-close|revoke|targets-list|target-status|server-preview|server-approve|server-execute)")
FIELDS={"enroll":set(),"session-open":set(),"session-status":{"session"},"step-up":{"session"},"session-close":{"session"},"revoke":{"session"},"targets-list":{"session"},"target-status":{"session","target_id"},"server-preview":{"session","operation_id","target_id","action"},"server-approve":{"session","operation_id","digest"},"server-execute":{"session","operation_id","digest"}}
METHODS={"enroll":"enroll","session-open":"open","session-status":"status","step-up":"step_up","session-close":"close","revoke":"revoke"}


class OwnerIdentityProvider:
    def __init__(self,sessions,inventory=None,actions=None):
        if type(sessions) is not OwnerSessions:raise ValueError("Explicit owner sessions required")
        contract=json.loads(files("lfc_owner.identity").joinpath("owner-session-v1.json").read_text())
        if contract["client_audiences"]!=CLIENTS or {k:set(v) for k,v in contract["commands"].items()}!=FIELDS or contract["owner_operations_enabled"] is not False:
            raise ValueError("Owner identity contract mismatch")
        if inventory is not None and type(inventory) is not TargetInventory:raise ValueError("Explicit registered test inventory required")
        if actions is not None and type(actions) is not ServerActions:raise ValueError("Explicit isolated test action provider required")
        self.sessions,self.inventory,self.actions=sessions,inventory,actions

    def invoke(self,path,token,body):
        route=ROUTE.fullmatch(path)
        if not route:return 404,{"code":"NOT_FOUND"}
        client,org,event,device,command=route.groups()
        if type(body) is not dict or set(body)!=FIELDS[command]:return 400,{"code":"INVALID_REQUEST"}
        try:
            args=(client,token,org,event,device)
            if "session" in body:args+= (body["session"],)
            if command in ("server-preview","server-approve","server-execute"):
                if self.actions is None:return 503,{"code":"UNAVAILABLE"}
                p,row=self.sessions.require_server_action(*args,"owner.server."+command.split("-")[1])
                if command=="server-preview":return 200,self.actions.preview(p,row,body["operation_id"],body["target_id"],body["action"])
                if command=="server-approve":return 200,self.actions.approve(p,row,body["operation_id"],body["digest"])
                return 200,self.actions.execute(p,row,body["operation_id"],body["digest"])
            if command in ("targets-list","target-status"):
                self.sessions.require_target_read(*args)
                if self.inventory is None:return 503,{"code":"UNAVAILABLE"}
                return 200,(self.inventory.listing(org,event) if command=="targets-list" else self.inventory.status(org,event,body["target_id"]))
            return 200,getattr(self.sessions,METHODS[command])(*args)
        except (OwnerDenied,ValueError):return 403,{"code":"DENIED"}
        except Exception:return 503,{"code":"UNAVAILABLE"}
