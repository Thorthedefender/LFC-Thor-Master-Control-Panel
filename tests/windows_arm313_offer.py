"""Verify real ARM313 P-256 receipt using exact Windows consumer sources and portable TLS."""
from pathlib import Path
from hashlib import sha256
from http.server import HTTPServer,BaseHTTPRequestHandler
from threading import Thread
import json,ssl,subprocess,tempfile,time,sys,shutil
ROOT=Path(__file__).resolve().parents[1]

def run(cohort,foundation):
    manifest=(cohort/"manifest.json").read_bytes()
    key=(cohort/"test-public-key.bin").read_bytes()
    point=cohort/"native-p256-test-public-key.bin"
    assert sha256(manifest).hexdigest()=="9d366d3c7cbf936f911df7f13d87bbd30f6b33fee73ff2a1321d1b2d8eefd790"
    assert sha256(key).hexdigest()=="51927a69ead5eef40208f57fad194934bd6cc153dea19f508519555f1eef0cd9"
    assert sha256(point.read_bytes()).hexdigest()=="af69628e4b8d1234d19ead468af6ca7a4bb9e3c6c2a67478c4091c852d9d4869"
    lane="owner-windows";row=json.loads((cohort/(lane+".offer.json")).read_bytes())
    with tempfile.TemporaryDirectory(prefix="lfc-arm313-window-offer-") as temp:
        root=Path(temp);binary=root/"verify"
        src=ROOT/"native/windows/update";tests=foundation/"tests/native/windows";shared=foundation/"native/windows"
        for source,digest in ((tests/"test_stage_store.hpp","cb3dcd89e9e180ced7179ca59897927ff78b92802ef3be9c1aeec4f290e538c9"),(tests/"update_receipt_test.cpp","0223cdb4634c85ebce79ade6a2c0fea8d1b0fe186cd9e8bc83ab76044a92a57a"),(shared/"update_curl.cpp","f06f0aea83dca230d2d34d85dd4913451a198142ebe07b9c6063670bf54c3a9f"),(shared/"update_curl.hpp","d764b0334124d7c560ddff4a4a0f0a6dc24b13f27689bee5b828f4538cab75a8")):
            assert sha256(source.read_bytes()).hexdigest()==digest
        for item in (tests/"test_stage_store.hpp",tests/"update_receipt_test.cpp",shared/"update_curl.cpp",shared/"update_curl.hpp"):shutil.copyfile(item,root/item.name)
        subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O2","-I",str(src),"-I",str(root),str(root/"update_receipt_test.cpp"),str(root/"update_curl.cpp"),str(src/"update_receipt.cpp"),str(src/"update_source.cpp"),str(src/"update_stage.cpp"),"-lcrypto","-lcurl","-o",str(binary)],check=True,timeout=90)
        cert,keyfile=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(keyfile),"-out",str(cert),"-days","1","-subj","/CN=lfc-arm313-receipt-test","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        content={lane+suffix:(cohort/(lane+suffix)).read_bytes() for suffix in (".offer.json",".offer.p256")}
        paths=[]
        class Handler(BaseHTTPRequestHandler):
            def log_message(self,*args):pass
            def do_GET(self):
                paths.append(self.path);prefix="/development-test/"
                if not self.path.startswith(prefix) or self.path[len(prefix):] not in content:self.send_error(404);return
                raw=content[self.path[len(prefix):]];self.send_response(200);self.send_header("Content-Length",str(len(raw)));self.end_headers();self.wfile.write(raw)
        ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);ctx.minimum_version=ssl.TLSVersion.TLSv1_3;ctx.load_cert_chain(cert,keyfile)
        class Server(HTTPServer):
            def get_request(self):
                conn,addr=super().get_request()
                try:conn.settimeout(3);return ctx.wrap_socket(conn,server_side=True),addr
                except BaseException:conn.close();raise
        with Server(("127.0.0.1",0),Handler) as server:
            thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            origin=f"https://127.0.0.1:{server.server_port}"
            sys.path.insert(0,str(ROOT/"scripts"))
            from update_fixture import cpp_source
            fixture=root/"public-config.json";fixture.write_text(json.dumps({
              "origin":origin,"channel":"development-test","host_platform":"linux-armv7-cpython313",
              "host_key_id":sha256(key).hexdigest(),"p256_public_point":point.read_bytes().hex(),"baseline_version":"0.1.0-dev.0",
              "baseline_sha256":"0"*64,"minimum_sequence":row["sequence"],"test_ca_file":str(cert)}))
            generated=cpp_source(fixture,lane)
            assert "linux-armv7-cpython313" in generated and "owner-windows" in generated and "No installation" in generated
            args=[str(binary),"https",origin,str(cert),str(point),lane,"development-test","linux-armv7-cpython313","0.1.0-dev.0","0"*64,str(row["sequence"]),str(int(time.time())),sha256(key).hexdigest()]
            try:
                good=subprocess.run(args,capture_output=True,text=True,timeout=15)
                assert good.returncode==0 and row["version"] in good.stdout and row["sha256"] in good.stdout,good
                assert paths==["/development-test/"+lane+".offer.json","/development-test/"+lane+".offer.p256"],paths
                for index,value in ((7,"linux-armv7-cpython312"),(5,"staff-windows"),(12,"0"*64),(11,str(int(time.time())+172800))):
                    bad=args.copy();bad[index]=value
                    result=subprocess.run(bad,capture_output=True,text=True,timeout=15);assert result.returncode==2 and not result.stdout,result
                raw=content[lane+".offer.p256"];content[lane+".offer.p256"]=bytes([raw[0]^1])+raw[1:]
                result=subprocess.run(args,capture_output=True,text=True,timeout=15);assert result.returncode==2 and not result.stdout,result
            finally:server.shutdown();thread.join(3)
    print("Exact owner Windows consumer ARM313 signed P-256 receipt over real portable TLS passed; CP312/wrong lane/key/expiry/tamper denied. Metadata only.")
if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute())
