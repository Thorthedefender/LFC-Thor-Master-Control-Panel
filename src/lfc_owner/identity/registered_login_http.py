"""Exact synthetic pre-proof owner login routes, only on configured bound TLS."""
from base64 import b64encode,b64decode
import re
from lfc_foundation.security import SecretValue
from lfc_foundation.values import decode_canonical
from .bound_bench_check import ROUTE as WAKE_ROUTE, SCOPES as WAKE_SCOPES
from .registered_diagnostics import ROUTE as DIAGNOSTICS_ROUTE,SCOPE as DIAGNOSTICS_SCOPE,COMMAND as DIAGNOSTICS_COMMAND

from .registered_reports import is_report_view,SCOPE as REPORT_SCOPE
from .registered_store_inventory import is_inventory_view,ROUTE as INVENTORY_ROUTE,SCOPE as INVENTORY_SCOPE,COMMAND as INVENTORY_COMMAND

STATUS_ROUTE=re.compile(r"/owner/v1/(windows|android)/orgs/([a-f0-9-]{36})/events/([a-f0-9-]{36})/devices/([a-f0-9-]{36})/(enroll|session-open|session-status|session-close|update-status)")

def require_bound_token(login,peer,token,path,raw=None):
    target=STATUS_ROUTE.fullmatch(path)
    if target is None:
        target=WAKE_ROUTE.fullmatch(path)
        if target is not None:login.require_wake()
        else:
            target=DIAGNOSTICS_ROUTE.fullmatch(path)
            if target is not None:login.require_diagnostics()
            else:
                target=INVENTORY_ROUTE.fullmatch(path)
                if target is None or not is_inventory_view(raw):raise ValueError("Registered login restricted scope.")
                login.require_store_inventory()
    client,org,event,device,command=target.groups()
    if (org,event)!=(login.org,login.event):raise ValueError("Registered login scope denied.")
    login.authorize_token(client,device,peer,token)
    if command in WAKE_SCOPES:
        principal=login.sessions.validators[client].authenticate(token)
        if WAKE_SCOPES[command] not in principal.scopes:
            raise ValueError("Registered wake scope denied.")
    if command==DIAGNOSTICS_COMMAND and DIAGNOSTICS_SCOPE not in login.sessions.validators[client].authenticate(token).scopes:
        raise ValueError("Registered diagnostics scope denied.")
    if command=="update-status" and is_report_view(raw):
        login.require_reports()
        if REPORT_SCOPE not in login.sessions.validators[client].authenticate(token).scopes:
            raise ValueError("Registered reports scope denied.")
    if command==INVENTORY_COMMAND and INVENTORY_SCOPE not in login.sessions.validators[client].authenticate(token).scopes:
        raise ValueError("Registered store inventory scope denied.")
    return client,command


ROUTE=re.compile(r"/owner-login/v1/(windows|android)/devices/([a-f0-9-]{36})/(challenge|complete)")


def dispatch(login,peer,path,raw):
    route=ROUTE.fullmatch(path)
    if login is None or route is None:raise ValueError("Registered login denied.")
    client,device,command=route.groups()
    data=decode_canonical(raw)
    if command=="challenge":
        if data!={}:raise ValueError("Invalid challenge.")
        challenge=login.start(client,device,peer)
        return 200,{"challenge_id":challenge.identifier,"message_b64":b64encode(challenge.message).decode("ascii")}
    if type(data) is not dict or set(data)!={"challenge_id","signature_b64","password","otp"}:
        raise ValueError("Invalid login envelope.")
    encoded=data["signature_b64"]
    if type(encoded) is not str or len(encoded)>108 or not encoded.isascii():
        raise ValueError("Invalid login signature.")
    signature=b64decode(encoded,validate=True)
    if not 1<=len(signature)<=80 or b64encode(signature).decode("ascii")!=encoded:
        raise ValueError("Invalid login signature.")
    password=data["password"]
    if type(password) is not str or len(password)>128:raise ValueError("Invalid login envelope.")
    result=login.login(client,device,peer,data["challenge_id"],signature,SecretValue(password.encode("utf-8")),data["otp"])
    return 200,{"client":result.client,"access_token":result.token,"expires_at":result.expires_at,"realm":"owner"}
