"""Fast isolated TLS and owner-proof regression with synthetic mocked store metadata.

This does not replace the actual selected signed host and exclusive plan witness.
"""
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from pathlib import Path
from socket import socket
from tempfile import TemporaryDirectory
from threading import Thread
from time import time
from uuid import uuid4
import json,ssl,sys

ROOT=Path(__file__).resolve().parents[1]

def digest(raw):return sha256(raw).hexdigest()

def private(path,raw):path.write_bytes(raw);path.chmod(0o600);return path

def canonical(data):return json.dumps(data,sort_keys=True,separators=(",",":")).encode()


def mock_plan(out,org,event,pin,profile,status,report,store,ca,host_sha):
    raw=canonical({"schema_version":1,"profile":"test","org_id":org,"event_id":event,"owner_profile_sha256":pin,
                   "bench_profile_sha256":digest(profile.read_bytes()),"status_config_sha256":digest(status.read_bytes()),
                   "report_config_sha256":digest(report.read_bytes()),"store_config_sha256":digest(store.read_bytes()),
                   "store_ca_sha256":digest(ssl.PEM_cert_to_DER_cert(ca.read_text())),"host_binding_sha256":host_sha})
    target=private(out/"owner-registered-store-inventory.json",raw)
    return {"config":str(target),"config_sha256":digest(raw),"activated":False}


def run(candidate,artifact,portable=None):
    sys.path.insert(0,str(artifact))
    import lfc_owner
    assert str(lfc_owner.__file__).startswith(str(artifact)+"/")
    from bound_owner_connector import certificate
    from registered_store_inventory_integration import run as integration
    with TemporaryDirectory(prefix="lfc-owner-inventory-fixture-") as td:
        root=Path(td);org,event=str(uuid4()),str(uuid4());profile=private(root/"profile",b"synthetic fixture");host_sha="b"*64
        cfgs={};proofs={};ports=set()
        for lane,field in (("status","read_proof"),("report","report_proof"),("store","store_proof")):
            dr=root/lane;dr.mkdir(mode=0o700);cert,key=certificate(dr,lane,"127.0.0.1")
            while True:
                with socket() as sock:sock.bind(("127.0.0.1",0));port=sock.getsockname()[1]
                if port not in ports:break
            ports.add(port);proof=private(dr/"proof.txt",f"synthetic-private-{lane}-proof-1234567890".encode())
            cfg=private(dr/"config.json",canonical({"org_id":org,"event_id":event,"origin":f"https://127.0.0.1:{port}",
                                                    "ca_file":cert.name,field:proof.name}))
            cfgs[lane]=(cfg,cert,key,port);proofs[lane]=proof
        cfg,cert,key,port=cfgs["store"]
        class Mock(BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path!=f"/internal/store-inventory/v1/orgs/{org}/events/{event}" or self.headers.get("Authorization")!="Bearer "+proofs["store"].read_text():self.send_error(403);return
                data={"schema_version":1,"profile":"test","status":"available","observed_at":int(time()),"current_sequence":7,
                      "generation":"recovery","retained_anchor":True,"pending_recovery":False,
                      "stores":{n:{"owner":o,"integrity":"verified","snapshot_bytes":512,"applied_migrations":m,"latest_migration":m}
                                for n,o,m in (("staff","LFC-Staff-System",19),("reg","LFC-Reg-System",14),("website","LFC-Website",2))},
                      "read_only":True,"live_health_checked":False,"operations_enabled":False}
                raw=canonical({"contract_version":"1.0.0","profile":"test","org_id":org,"event_id":event,
                               "host_binding_sha256":host_sha,"bench_profile_sha256":digest(profile.read_bytes()),"inventory":data})
                self.send_response(200);self.send_header("Content-Type","application/json");self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
            def log_message(self,*args):pass
        with HTTPServer(("127.0.0.1",port),Mock) as server:
            ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3
            ctx.load_cert_chain(cert,key);server.socket=ctx.wrap_socket(server.socket,server_side=True)
            th=Thread(target=server.serve_forever,daemon=True);th.start()
            try:integration(candidate,root,profile,cfgs["status"][0],cfgs["report"][0],cfg,key,host_sha,artifact,test_plan=mock_plan,portable=portable)
            finally:server.shutdown();th.join(3)


if __name__=="__main__":run(*(Path(p).resolve() for p in sys.argv[1:3]),portable=[Path(sys.argv[3]).resolve()] if len(sys.argv)>3 else None)
