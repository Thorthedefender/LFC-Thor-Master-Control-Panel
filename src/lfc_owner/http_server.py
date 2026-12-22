"""Isolated HTTPS diagnostic surface; no owner operations before explicit owner policy."""
from http.server import HTTPServer, BaseHTTPRequestHandler
import json
from lfc_foundation.security import TlsServerPolicy
from lfc_foundation.values import decode_canonical
from .identity.provider import OwnerIdentityProvider


class LocalServer(HTTPServer):
    def __init__(self, port, runtime, policy, owner=None):
        if runtime.config.profile != "test" or type(policy) is not TlsServerPolicy:
            raise ValueError("Explicit synthetic test TLS required.")
        if owner is not None and type(owner) is not OwnerIdentityProvider:raise ValueError("Invalid owner test provider")
        self.runtime = runtime
        self.owner=owner
        super().__init__(("127.0.0.1", port), Handler)
        try:
            self.context = policy.context()
        except BaseException:
            self.server_close()
            raise

    def get_request(self):
        connection, address = self.socket.accept()
        try:
            connection.settimeout(2)
            wrapped = self.context.wrap_socket(connection, server_side=True)
            return wrapped, address
        except BaseException:
            connection.close()
            raise


class Handler(BaseHTTPRequestHandler):
    server_version = "LFC-Owner-Local"
    sys_version = ""

    def log_message(self, *args):
        return

    def _json(self, status, payload):
        raw = json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(raw)))
        self.send_header("Connection", "close")
        self.end_headers()
        if self.command != "HEAD":
            self.wfile.write(raw)
        self.close_connection = True

    def do_GET(self):
        if any(self.headers.get(h) is not None for h in ("Authorization", "Cookie", "Content-Length", "Transfer-Encoding")):
            self._json(400, {"code": "CREDENTIALS_OR_BODY_NOT_ACCEPTED"})
        elif self.path in ("/healthz", "/readyz"):
            try:
                status, result = self.server.runtime.report(self.path == "/readyz")
            except Exception:
                status, result = 503, {"code": "NOT_READY"}
            self._json(status, result)
        else:
            self._json(404, {"code": "NOT_FOUND"})

    def do_POST(self):
        if self.server.owner is None:return self._json(405,{"code":"METHOD_DENIED"})
        auth=self.headers.get("Authorization","")
        if len(self.headers.get_all("Authorization",[]))!=1 or not auth.startswith("Bearer ") or self.headers.get("Cookie") is not None:
            return self._json(403,{"code":"DENIED"})
        if self.headers.get("Content-Type")!="application/json" or self.headers.get("Transfer-Encoding") is not None or len(self.headers.get_all("Content-Length",[]))!=1:
            return self._json(400,{"code":"INVALID_REQUEST"})
        try:
            length=int(self.headers["Content-Length"])
            if not 0<length<=8192:raise ValueError
            raw=self.rfile.read(length)
            if len(raw)!=length:raise ValueError
            body=decode_canonical(raw)
        except (ValueError,OSError):return self._json(400,{"code":"INVALID_REQUEST"})
        status,result=self.server.owner.invoke(self.path,auth[7:],body)
        self._json(status,result)

    def denied_method(self):self._json(405,{"code":"METHOD_DENIED"})
    do_PUT = do_DELETE = do_PATCH = do_HEAD = do_OPTIONS = denied_method

    def send_error(self, code, message=None, explain=None):
        self._json(code, {"code": "REQUEST_DENIED"})
