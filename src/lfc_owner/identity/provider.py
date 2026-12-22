"""Narrow synthetic owner identity and registered disposable target commands."""
import re,json
from importlib.resources import files
from .sessions import OwnerSessions,OwnerDenied,CLIENTS
from ..targets.inventory import TargetInventory
from ..targets.actions import ServerActions
from ..targets.server_diagnostics import ServerDiagnostics
from ..targets.host_sample import ENVELOPE_FIELDS,METRIC_FIELDS
from ..targets.app_actions import ApplicationActions
from ..targets.db_actions import DatabaseActions
from ..summary.gateway import SummaryGateway
from ..updates.gateway import UpdateStatusGateway

ROUTE=re.compile(r"/owner/v1/(windows|android)/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/devices/([a-f0-9-]{36})/(enroll|session-open|session-status|step-up|session-close|revoke|targets-list|target-status|server-preview|server-approve|server-execute|server-diagnostics|server-config-preview|app-status|app-preview|app-approve|app-execute|db-status|db-preview|db-approve|db-execute|summary-status|update-status)")
FIELDS={"enroll":set(),"session-open":set(),"session-status":{"session"},"step-up":{"session"},"session-close":{"session"},"revoke":{"session"},"targets-list":{"session"},"target-status":{"session","target_id"},"server-preview":{"session","operation_id","target_id","action"},"server-approve":{"session","operation_id","digest"},"server-execute":{"session","operation_id","digest"},"server-diagnostics":{"session","target_id"},"server-config-preview":{"session","target_id","proposed"},"app-status":{"session","target_id"},"app-preview":{"session","operation_id","target_id","candidate_sha256"},"app-approve":{"session","operation_id","digest"},"app-execute":{"session","operation_id","digest"},"db-status":{"session","target_id"},"db-preview":{"session","operation_id","target_id","kind","snapshot_id"},"db-approve":{"session","operation_id","digest"},"db-execute":{"session","operation_id","digest"},"summary-status":{"session"}}
METHODS={"enroll":"enroll","session-open":"open","session-status":"status","step-up":"step_up","session-close":"close","revoke":"revoke"}


class OwnerIdentityProvider:
    def __init__(self,sessions,inventory=None,actions=None,app_actions=None,db_actions=None,summary=None,updates=None):
        if type(sessions) is not OwnerSessions:raise ValueError("Explicit owner sessions required")
        contract=json.loads(files("lfc_owner.identity").joinpath("owner-session-v1.json").read_text())
        if contract["client_audiences"]!=CLIENTS or {k:set(v) for k,v in contract["commands"].items()}!=FIELDS or contract["owner_operations_enabled"] is not False:
            raise ValueError("Owner identity contract mismatch")
        if inventory is not None and type(inventory) is not TargetInventory:raise ValueError("Explicit registered test inventory required")
        if actions is not None and type(actions) is not ServerActions:raise ValueError("Explicit isolated test action provider required")
        if app_actions is not None and type(app_actions) is not ApplicationActions:raise ValueError("Explicit isolated app provider required")
        if db_actions is not None and type(db_actions) is not DatabaseActions:raise ValueError("Explicit isolated db provider required")
        if summary is not None and type(summary) is not SummaryGateway:raise ValueError("Explicit pinned summary gateway required")
        extension=json.loads(files("lfc_owner.identity").joinpath("owner-update-status-v1.json").read_text())
        if extension["command"]!="update-status" or extension["fields"]!=["session"] or extension["scope"]!="owner.update.read" or extension["operations_enabled"] is not False:
            raise ValueError("Owner update extension contract mismatch")
        if updates is not None and type(updates) is not UpdateStatusGateway:raise ValueError("Explicit pinned update status gateway required")
        host=json.loads(files("lfc_owner.identity").joinpath("owner-server-host-sample-v1.json").read_text())
        if host["version"]!="1.0.0" or host["profile"]!="test" or host["command"]!="server-diagnostics" or set(host["fields"])!=FIELDS["server-diagnostics"] or host["scope"]!="owner.server.diagnostics" or host["response_additive_field"]!="host_sample" or set(host["envelope_fields"])!=ENVELOPE_FIELDS or set(host["metric_fields"])!=METRIC_FIELDS or set(host["status"])!={"ready","unavailable"} or host["operations_enabled"] is not False:
            raise ValueError("Owner host sample contract mismatch")

        self.updates=updates
        self.summary=summary
        self.db_actions=db_actions
        self.app_actions=app_actions
        self.sessions,self.inventory,self.actions=sessions,inventory,actions
        self.diagnostics=ServerDiagnostics(actions) if actions else None

    def invoke(self,path,token,body):
        route=ROUTE.fullmatch(path)
        if not route:return 404,{"code":"NOT_FOUND"}
        client,org,event,device,command=route.groups()
        expected={"session"} if command=="update-status" else FIELDS[command]
        if type(body) is not dict or set(body)!=expected:return 400,{"code":"INVALID_REQUEST"}
        try:
            args=(client,token,org,event,device)
            if "session" in body:args+= (body["session"],)
            if command=="update-status":
                row=self.sessions.require_update_read(*args)
                if self.updates is None:return 503,{"code":"UNAVAILABLE"}
                return 200,self.updates.report(row)
            if command=="summary-status":
                row=self.sessions.require_summary_read(*args)
                if self.summary is None:return 503,{"code":"UNAVAILABLE"}
                return 200,self.summary.report(row)
            if command in ("db-status","db-preview","db-approve","db-execute"):
                if self.db_actions is None:return 503,{"code":"UNAVAILABLE"}
                p,row=self.sessions.require_db_action(*args,"owner.db."+command.split("-")[1])
                if command=="db-status":return 200,self.db_actions.status(row,body["target_id"])
                if command=="db-preview":return 200,self.db_actions.preview(p,row,body["operation_id"],body["target_id"],body["kind"],body["snapshot_id"])
                if command=="db-approve":return 200,self.db_actions.approve(p,row,body["operation_id"],body["digest"])
                return 200,self.db_actions.execute(p,row,body["operation_id"],body["digest"])
            if command in ("app-status","app-preview","app-approve","app-execute"):
                if self.app_actions is None:return 503,{"code":"UNAVAILABLE"}
                p,row=self.sessions.require_app_action(*args,"owner.app."+command.split("-")[1])
                if command=="app-status":return 200,self.app_actions.status(row,body["target_id"])
                if command=="app-preview":return 200,self.app_actions.preview(p,row,body["operation_id"],body["target_id"],body["candidate_sha256"])
                if command=="app-approve":return 200,self.app_actions.approve(p,row,body["operation_id"],body["digest"])
                return 200,self.app_actions.execute(p,row,body["operation_id"],body["digest"])
            if command in ("server-diagnostics","server-config-preview"):
                if self.diagnostics is None:return 503,{"code":"UNAVAILABLE"}
                scope="owner.server.diagnostics" if command=="server-diagnostics" else "owner.server.config-preview"
                _,row=self.sessions.require_server_action(*args,scope)
                return 200,(self.diagnostics.report(row,body["target_id"]) if command=="server-diagnostics" else self.diagnostics.config_preview(row,body["target_id"],body["proposed"]))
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
