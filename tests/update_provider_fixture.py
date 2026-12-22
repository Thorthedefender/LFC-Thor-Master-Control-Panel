"""Separate actual Foundation dev.25 host updater/status provider test process."""
from pathlib import Path
from hashlib import sha256
from http.server import HTTPServer, BaseHTTPRequestHandler
from threading import Thread
import json,re,signal,sys,secrets

package,cohort,root,cert,key,org,event,*chosen=sys.argv[1:]
if chosen not in ([],["arm313"]):raise ValueError("Unknown synthetic status fixture lane")
arm=bool(chosen)
package,cohort,root,cert,key=map(Path,(package,cohort,root,cert,key))
expected_provider="93450d56e43dcf5a59f3ff05bf5c90db0d229508bc778104de2adf8b77b1fac7" if arm else "956b5e4409ee25494e827b7729526bef802beb671fb374ea299e52bcc7920f28"
if sha256(package.read_bytes()).hexdigest()!=expected_provider:
    raise ValueError("Exact reviewed Foundation provider required")
sys.path.insert(0,str(package))
from lfc_foundation.config import Config
from lfc_foundation.security import SecretValue,TlsServerPolicy,TlsClientPolicy
from lfc_foundation.ecosystem.engine import HostUpdater,write_new
from lfc_foundation.ecosystem.bench import DiagnosticBenchRuntime
from lfc_foundation.ecosystem.manifest import verify_release,verify_compatibility,verify_artifacts
from lfc_foundation.ecosystem.transport import FixedTlsSource
from lfc_foundation.ecosystem.status_server import TestStatusServer

channel,platform="development-test",("linux-armv7-cpython313" if arm else "linux-x86_64-cpython312")
public=(cohort/"test-public-key.bin").read_bytes()
if sha256(public).hexdigest()!=("51927a69ead5eef40208f57fad194934bd6cc153dea19f508519555f1eef0cd9" if arm else "8cc9189773d3733e9bdc751f41d4ad27eb08e0e8311f624b17e7bc23085389fd"):
    raise ValueError("Exact delivered disposable test trust required")
manifest=(cohort/"manifest.json").read_bytes()
if sha256(manifest).hexdigest()!=("9d366d3c7cbf936f911df7f13d87bbd30f6b33fee73ff2a1321d1b2d8eefd790" if arm else "d97415c4ce28586700a0366c3aff643d43832e1ef522966e01c5ebb116720b68"):
    raise ValueError("Exact delivered cohort required")
data=verify_release(manifest,(cohort/"manifest.ed25519").read_bytes(),public,channel=channel,host_platform=platform,known_good=True)
verify_compatibility((cohort/"compatibility.json").read_bytes(),data);verify_artifacts(cohort,data)
# Re-sign identical verified artifacts for a fresh short-lived local test
# sequence. Never use the discarded original signing key or extend its approval.
from datetime import datetime,timezone,timedelta
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from lfc_foundation.values import format_timestamp,new_id,encode_canonical
from lfc_foundation.ecosystem.manifest import sign_release
private=Ed25519PrivateKey.generate();public=private.public_key().public_bytes_raw()
now=datetime.now(timezone.utc).replace(microsecond=0)
data.update(release_id=new_id(),approval_id=new_id(),key_id=sha256(public).hexdigest(),
            created_at=format_timestamp(now),expires_at=format_timestamp(now+timedelta(minutes=10)))
manifest=encode_canonical(data);signature=sign_release(manifest,SecretValue(private.private_bytes_raw()),profile="test")
del private
allowed={r["name"] for r in data["artifacts"]}|{"compatibility.json","manifest.json","manifest.ed25519"}
class Handler(BaseHTTPRequestHandler):
    def log_message(self,*args):pass
    def do_GET(self):
        m=re.fullmatch(r"/development-test/([A-Za-z0-9_.-]+)",self.path)
        if m is None or m.group(1) not in allowed:self.send_error(404);return
        name=m.group(1)
        raw=manifest if name=="manifest.json" else signature if name=="manifest.ed25519" else (cohort/name).read_bytes()
        self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
class Server(HTTPServer):
    def get_request(self):
        conn,addr=super().get_request()
        try:conn.settimeout(3);return tls.context().wrap_socket(conn,server_side=True),addr
        except BaseException:conn.close();raise
tls=TlsServerPolicy(cert,key)
with Server(("127.0.0.1",0),Handler) as source_server:
    thread=Thread(target=source_server.serve_forever,daemon=True);thread.start()
    runtime=DiagnosticBenchRuntime(root/"runtime",cert,key)
    try:
        runtime.setup_fresh(cohort)
        source=FixedTlsSource(f"https://127.0.0.1:{source_server.server_port}",channel,TlsClientPolicy(ca_file=cert))
        updater=HostUpdater(Config(profile="test"),root/"host",source,public,channel,platform,runtime)
        if updater.poll_once()!="activated":raise RuntimeError("Actual cohort test activation failed")
        proof=SecretValue(secrets.token_urlsafe(32).encode());write_new(root/"host-read-proof.txt",proof.reveal_bytes())
        with TestStatusServer(updater,proof,tls,org,event,profile="test") as server:
            print(json.dumps({"origin":f"https://127.0.0.1:{server.server_port}","release_id":data["release_id"],"host_platform":platform}),flush=True)
            def stop(*args):raise KeyboardInterrupt
            signal.signal(signal.SIGTERM,stop)
            try:server.serve_forever(poll_interval=.1)
            except KeyboardInterrupt:pass
    finally:
        runtime.stop();source_server.shutdown();thread.join(3)
