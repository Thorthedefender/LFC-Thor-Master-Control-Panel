"""Exercise exact portable app's fixed native lane against a real signed test cohort TLS source."""
from pathlib import Path
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from threading import Thread
import json,ssl,sys,tempfile,subprocess,time

def run(jar,cohort,main,lane):
    with tempfile.TemporaryDirectory(prefix="lfc-app-offer-") as temp:
        root=Path(temp);cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-app-offer","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        proof=(cohort/"test-public-key.bin").read_bytes();point=cohort/"native-p256-test-public-key.bin"
        row=json.loads((cohort/(lane+".offer.json")).read_bytes())
        content={lane+suffix:(cohort/(lane+suffix)).read_bytes() for suffix in (".offer.json",".offer.p256")}
        requests=[];prefix="/development-test/"
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                requests.append(self.path)
                prefix="/development-test/"
                if not self.path.startswith(prefix) or self.path[len(prefix):] not in content:self.send_error(404);return
                raw=content[self.path[len(prefix):]];self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(cert,key)
        class Server(HTTPServer):
            def get_request(self):
                conn,addr=super().get_request()
                try:conn.settimeout(3);return ctx.wrap_socket(conn,server_side=True),addr
                except BaseException:conn.close();raise
        with Server(("127.0.0.1",0),Handler) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            try:
                base=["java","-cp",str(jar),main,"--offer",f"https://127.0.0.1:{server.server_port}",str(cert),str(point),sha256(proof).hexdigest(),row["host_platform"],row["channel"]]
                args=[row["version"],row["sha256"],str(row["sequence"]),str(int(time.time()))]
                result=subprocess.run([*base,*args],capture_output=True,text=True,timeout=12)
                assert result.returncode==0 and result.stdout.strip()==f"current {row['version']} {row['sequence']}",result
                assert requests==[prefix+lane+".offer.json",prefix+lane+".offer.p256"]
                requests.clear()
                bad=subprocess.run([*base,row["version"],"0"*64,*args[2:]],capture_output=True,text=True,timeout=12)
                assert bad.returncode==2 and not bad.stdout,bad
                # A different real signed lane served at the expected path is still denied.
                wrong="owner-android" if lane=="attendee-staff-android" else "attendee-staff-android"
                for suffix in (".offer.json",".offer.p256"):content[lane+suffix]=(cohort/(wrong+suffix)).read_bytes()
                denied=subprocess.run([*base,*args],capture_output=True,text=True,timeout=12)
                assert denied.returncode==2 and not denied.stdout,denied
                assert all(path in (prefix+lane+".offer.json",prefix+lane+".offer.p256") for path in requests)
                # Explicit staging is a separate test action. Restore the exact
                # lane receipt, then download only its signed artifact name.
                for suffix in (".offer.json",".offer.p256"):content[lane+suffix]=(cohort/(lane+suffix)).read_bytes()
                name=row["name"];content[name]=(cohort/name).read_bytes()
                stage=root/"private-stage";stage.mkdir(mode=0o700)
                staging=base.copy();staging[4]="--stage"
                stage_args=["0.1.0-dev.0","0"*64,str(row["sequence"]),str(int(time.time())),str(stage)]
                requests.clear();staged=subprocess.run([*staging,*stage_args],capture_output=True,text=True,timeout=30)
                assert staged.returncode==0 and staged.stdout.startswith("verified-test-staging-only"),staged
                assert next(stage.rglob(name)).read_bytes()==content[name]
                assert requests==[prefix+lane+".offer.json",prefix+lane+".offer.p256",prefix+name]
                requests.clear();again=subprocess.run([*staging,*stage_args],capture_output=True,text=True,timeout=30)
                assert again.returncode==0 and again.stdout.startswith("already-verified-test-staging"),again
                assert requests==[prefix+lane+".offer.json",prefix+lane+".offer.p256"]
                bad_dir=root/"private-bad-stage";bad_dir.mkdir(mode=0o700);content[name]=b"x"+content[name][1:]
                invalid=subprocess.run([*staging,*stage_args[:-1],str(bad_dir)],capture_output=True,text=True,timeout=30)
                assert invalid.returncode==2 and not list(bad_dir.iterdir()),invalid

            finally:server.shutdown();thread.join(3)
    print("Exact portable "+lane+" app: real signed P-256 metadata, fixed lane, exact explicit test staging, immutable repeat and tamper denial passed.")
if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute(),sys.argv[3],sys.argv[4])
