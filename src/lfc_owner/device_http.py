"""Optional IPv6 synthetic-only owner HTTPS transport; no public or legacy fallback."""
from base64 import b64decode,b64encode
from binascii import Error as Base64Error
from http.server import BaseHTTPRequestHandler,HTTPServer
from ipaddress import IPv6Address,IPv6Network
from socket import AF_INET6,IPPROTO_IPV6,IPV6_V6ONLY
from time import monotonic
import json

from lfc_foundation.config import Config
from lfc_foundation.identity import IdentityError
from lfc_foundation.security import TlsServerPolicy
from lfc_foundation.values import decode_canonical
from .identity.bound_provider import BoundOwnerProvider
from .identity.registered_login import RegisteredOwnerLogin
from .identity.registered_login_http import dispatch as registered_login, require_bound_token

ULA=IPv6Network("fc00::/7")


def _base64(value,limit):
    if type(value) is not str or not value.isascii() or len(value)>4*((limit+2)//3):
        raise ValueError("Invalid proof envelope.")
    raw=b64decode(value,validate=True)
    if not 1<=len(raw)<=limit or b64encode(raw).decode("ascii")!=value:
        raise ValueError("Invalid proof envelope.")
    return raw


class BoundOwnerServer(HTTPServer):
    """Explicit ULA test bind or ::1 denial-test bind; no internet exposure."""
    address_family=AF_INET6
    def __init__(self,config,bind,port,tls,provider,*,login=None):
        if (type(config) is not Config or config.profile!="test" or type(provider) is not BoundOwnerProvider
                or type(tls) is not TlsServerPolicy or tls.minimum_version!="1.3"
                or type(port) is not int or not 0<=port<=65535 or type(bind) is not str or "%" in bind):
            raise ValueError("Explicit IPv6 synthetic test listener required.")
        ip=IPv6Address(bind)
        if ip!=IPv6Address("::1") and (ip not in ULA or any(IPv6Address(peer) not in ULA for peer in provider.registered_peers)):
            raise ValueError("Only explicit local ULA test bind and approved ULA peers are permitted.")
        if login is not None and (type(login) is not RegisteredOwnerLogin or login.sessions is not provider.provider.sessions or login.devices!=provider.inventory):
            raise ValueError("Exact registered-login identity and inventory required.")
        if login is not None and ((login.wake_actions is None)!=(provider.bench_check is None)
                or login.wake_actions is not None and provider.bench_check.actions is not login.wake_actions
                or provider.registered_diagnostics is not login.diagnostics
                or provider.registered_reports is not login.reports
                or provider.registered_store_inventory is not login.store_inventory
                or provider.level0 is not None):
            raise ValueError("Exact registered wake capability required.")
        if login is None and (provider.registered_diagnostics is not None or provider.registered_reports is not None or provider.registered_store_inventory is not None):
            raise ValueError("Registered diagnostics require registered login.")
        self.login=login
        self.provider,self.bind=provider,str(ip)
        self._context=tls.context()
        self._challenges=[]
        super().__init__((self.bind,port),Handler)
        self.authority=f"[{self.bind}]:{self.server_port}"

    def server_bind(self):
        self.socket.setsockopt(IPPROTO_IPV6,IPV6_V6ONLY,1)
        super().server_bind()

    def get_request(self):
        conn,addr=super().get_request()
        try:
            peer=str(IPv6Address(addr[0]))
            if not self.provider.allows_peer(peer) and not (self.bind=="::1" and peer=="::1"):
                raise OSError("Peer denied.")
            conn.settimeout(4)
            return self._context.wrap_socket(conn,server_side=True),addr
        except BaseException:
            conn.close()
            raise

    def allow_challenge(self):
        now=monotonic()
        self._challenges=[x for x in self._challenges if now-x<60]
        if len(self._challenges)>=120:
            return False
        self._challenges.append(now)
        return True

    def handle_error(self,request,client_address):
        # No raw headers, tokens or operation details in logs.
        return


class Handler(BaseHTTPRequestHandler):
    server_version="LFC-Owner-Device-Test"
    sys_version=""
    def log_message(self,*args):pass

    def _json(self,status,payload):
        raw=json.dumps(payload,separators=(",",":"),sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type","application/json")
        self.send_header("Content-Length",str(len(raw)))
        self.send_header("Cache-Control","no-store")
        self.send_header("Connection","close")
        self.end_headers()
        self.wfile.write(raw)
        self.close_connection=True

    def _request(self,limit,*,preproof=False):
        if (self.headers.get_all("Host")!=[self.server.authority]
                or self.headers.get_all("Content-Type")!=["application/json"]
                or any(self.headers.get(h) is not None for h in
                       ("Cookie","Origin","Forwarded","X-Forwarded-For","Transfer-Encoding","Proxy-Authorization"))):
            raise ValueError("Request denied.")
        auth=self.headers.get_all("Authorization") or []
        sizes=self.headers.get_all("Content-Length") or []
        if ((bool(auth) if preproof else len(auth)!=1 or not auth[0].startswith("Bearer "))
                or len(sizes)!=1 or not sizes[0].isdigit() or not 0<int(sizes[0])<=limit):
            raise ValueError("Request denied.")
        length=int(sizes[0]);raw=self.rfile.read(length)
        if len(raw)!=length:raise ValueError("Request denied.")
        return (None if preproof else auth[0][7:]),raw

    def do_POST(self):
        peer=str(IPv6Address(self.client_address[0]))
        try:
            if self.path.startswith("/owner-login/v1/"):
                if self.server.login is None or any(self.headers.get(h) is not None for h in ("X-LFC-Challenge-ID","X-LFC-Signature")):
                    raise ValueError("Registered login denied.")
                _,raw=self._request(4096,preproof=True)
                if not self.server.allow_challenge():return self._json(429,{"code":"RATE_LIMIT"})
                status,result=registered_login(self.server.login,peer,self.path,raw)
                return self._json(status,result)
            if self.path=="/owner-device/v1/challenge":
                token,raw=self._request(15000)
                if self.headers.get("X-LFC-Challenge-ID") is not None or self.headers.get("X-LFC-Signature") is not None:
                    raise ValueError("Unexpected proof header.")
                data=decode_canonical(raw)
                if type(data) is not dict or set(data)!={"path","body_b64"}:
                    raise ValueError("Invalid envelope.")
                if not self.server.allow_challenge():
                    return self._json(429,{"code":"RATE_LIMIT"})
                body=_base64(data["body_b64"],8192)
                if self.server.login is not None:require_bound_token(self.server.login,peer,token,data["path"],body)
                challenge=self.server.provider.challenge(peer,token,data["path"],body)
                return self._json(200,{"challenge_id":challenge.challenge_id,
                                      "message_b64":b64encode(challenge.message).decode("ascii")})
            token,raw=self._request(8192)
            challenges=self.headers.get_all("X-LFC-Challenge-ID") or []
            signatures=self.headers.get_all("X-LFC-Signature") or []
            if len(challenges)!=1 or len(signatures)!=1:
                raise ValueError("Device proof required.")
            bound=require_bound_token(self.server.login,peer,token,self.path,raw) if self.server.login is not None else None
            status,result=self.server.provider.invoke(peer,token,self.path,raw,challenges[0],_base64(signatures[0],80))
            if bound is not None and bound[1]=="session-close" and status==200:self.server.login.revoke_token(bound[0],token)
            return self._json(status,result)
        except (IdentityError,ValueError,Base64Error,TimeoutError):
            return self._json(403,{"code":"DEVICE_PROOF_DENIED"})
        except Exception:
            return self._json(503,{"code":"UNAVAILABLE"})

    def send_error(self,code,message=None,explain=None):
        self._json(code,{"code":"REQUEST_DENIED"})

    def denied(self):
        return self._json(405,{"code":"METHOD_DENIED"})
    do_GET=do_HEAD=do_OPTIONS=do_PUT=do_PATCH=do_DELETE=denied
