"""Isolated synthetic diagnostic targets with actual resource samples on loopback TLS."""
from http.server import HTTPServer,BaseHTTPRequestHandler
import json,resource,shutil
from pathlib import Path
from .application import ManagedApplication
from .database import RegisteredTestDatabase


class TestTargetServer(HTTPServer):
    def __init__(self,kind,root,policy,managed=None):
        self.kind=kind;self.root=Path(root);self.ready=True;self.managed=managed
        self.context=policy.context()
        super().__init__(("127.0.0.1",0),Handler)

    def get_request(self):
        conn,address=self.socket.accept()
        try:conn.settimeout(2);return self.context.wrap_socket(conn,server_side=True),address
        except BaseException:conn.close();raise

    def report(self):
        disk=shutil.disk_usage(self.root)
        return {"service":"lfc-test-"+self.kind,"version":self.managed.version() if type(self.managed) in (ManagedApplication,RegisteredTestDatabase) else "0.1.0-test","profile":"test","ready":self.ready if self.managed is None else self.managed.status()=="running",
                "resource_sample":{"rss_kib":int(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss),
                    "disk_free_bytes":disk.free,"storage_total_bytes":disk.total}}


class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        if self.path!="/healthz" or any(self.headers.get(h) is not None for h in ("Authorization","Cookie","Content-Length","Transfer-Encoding")):
            self._json(404,{"code":"NOT_FOUND"})
        else:self._json(200,self.server.report())
    def do_POST(self):self._json(405,{"code":"DENIED"})
    def _json(self,status,value):
        body=json.dumps(value,separators=(",",":"),sort_keys=True).encode()
        self.send_response(status);self.send_header("Content-Type","application/json");self.send_header("Cache-Control","no-store");self.send_header("Content-Length",str(len(body)));self.send_header("Connection","close");self.end_headers();self.wfile.write(body);self.close_connection=True
