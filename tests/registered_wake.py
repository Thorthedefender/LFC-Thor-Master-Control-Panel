"""Real registered password/TOTP and bound request TLS to dedicated local wake server."""
from base64 import b64encode, b64decode
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
import http.client,json,ssl,sys,subprocess

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))


def run(candidate,artifact=None,java_classes=None):
    if artifact is not None:sys.path.insert(0,str(artifact))
    from lfc_owner.bootstrap import verified_foundation
    if artifact is not None:
        import lfc_owner
        assert str(lfc_owner.__file__).startswith(str(artifact)+"/")
    from bound_owner_connector import certificate
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-registered-wake-") as td:
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.config import Config
        from lfc_foundation.ecosystem.wake_server import TestWakeControl,TestWakeServer
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import SecretValue,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from lfc_owner.identity.registered_login import RegisteredOwnerLogin,initialize,_otp
        from lfc_owner.identity.sessions import CLIENTS
        from lfc_owner.identity.provider import OwnerIdentityProvider
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.identity.registered_wake import open_wake
        from lfc_owner.device_http import BoundOwnerServer,Handler
        from lfc_owner.updates.gateway import load_fixture_config
        root=Path(td);cfg=Config(profile="test")
        identity=root/"identity";ledger=root/"ledger";ledger.mkdir(mode=0o700)
        status_root=root/"status";status_root.mkdir(mode=0o700)
        wake_root=root/"wake";wake_root.mkdir(mode=0o700)
        actor,subject,org,event=(new_id() for _ in range(4))
        devices={c:new_id() for c in CLIENTS};peers={"windows":"fd12::10","android":"fd12::11"}
        keys={c:ec.generate_private_key(ec.SECP256R1()) for c in CLIENTS}
        rows=tuple(OwnerDevice(devices[c],actor,CLIENTS[c],peers[c],keys[c].public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)) for c in CLIENTS)
        password=SecretValue(b"synthetic long owner password")
        seed=SecretValue(bytes(range(32)));wall=[1800000000];clock=lambda:wall[0]
        pin=initialize(identity,actor,subject,org,event,rows,password,seed,confirm_test_only=True)
        def reopen():return RegisteredOwnerLogin.reopen(cfg,identity,pin,clock=clock)
        def denied(fn):
            try:fn()
            except (ValueError,OSError,RuntimeError):return
            raise AssertionError("Unsafe wake configuration accepted")
        cert,key=certificate(root,"device","::1")
        read_ca,_=certificate(status_root,"read","127.0.0.1")
        wake_ca,wake_key=certificate(wake_root,"wake","127.0.0.1")
        ca_sha=sha256(ssl.PEM_cert_to_DER_cert(wake_ca.read_text())).hexdigest()
        read_proof=b"r"*48;wake_proof=b"w"*48
        def private(path,raw):
            path.write_bytes(raw);path.chmod(0o600);return path
        class Control(TestWakeControl):
            def __init__(self):self.manifest="a"*64;self.release=new_id();self.calls=[];self.receipts={}
            def review(self):return {"sequence":1,"release_id":self.release,"manifest_sha256":self.manifest}
            def queue(self,request_id,expected_manifest_sha256):
                assert expected_manifest_sha256==self.manifest
                self.calls.append(request_id)
                return self.receipts.setdefault(request_id,{"request_id":request_id,"manifest_sha256":self.manifest,
                    "status":"queued","queued_at":clock(),"expires_at":clock()+1800,"claimed_at":None,"result":None})
        control=Control()
        with TestWakeServer(control,SecretValue(wake_proof),TlsServerPolicy(wake_ca,wake_key),org,event,profile="test",clock=clock) as relay:
            worker=Thread(target=relay.serve_forever,daemon=True);worker.start()
            try:
                sp=private(status_root/"proof",read_proof);wp=private(wake_root/"proof",wake_proof)
                status_port=1 if relay.server_port!=1 else 2
                status_bytes=encode_canonical({"org_id":org,"event_id":event,"origin":f"https://127.0.0.1:{status_port}",
                    "ca_file":read_ca.name,"read_proof":sp.name})
                wake_bytes=encode_canonical({"org_id":org,"event_id":event,"origin":f"https://127.0.0.1:{relay.server_port}",
                    "ca_file":wake_ca.name,"wake_proof":wp.name})
                sc=private(status_root/"config.json",status_bytes);wc=private(wake_root/"config.json",wake_bytes)
                sd,wd=sha256(status_bytes).hexdigest(),sha256(wake_bytes).hexdigest()
                def scope(login,**kw):
                    args=dict(status_path=sc,status_sha=sd,wake_path=wc,wake_sha=wd,ca_sha=ca_sha,ledger_root=ledger)
                    args.update(kw);return open_wake(cfg,login,**args)
                def invalid(**kw):
                    login=reopen()
                    try:
                        with scope(login,**kw):raise AssertionError("Unsafe capability")
                    finally:login.close()
                denied(lambda:invalid(wake_sha="0"*64));denied(lambda:invalid(ca_sha="0"*64))
                private(wp,read_proof);denied(invalid);private(wp,wake_proof)
                other=encode_canonical({"org_id":org,"event_id":new_id(),"origin":f"https://127.0.0.1:{relay.server_port}",
                    "ca_file":wake_ca.name,"wake_proof":wp.name})
                private(wc,other);denied(lambda:invalid(wake_sha=sha256(other).hexdigest()));private(wc,wake_bytes)
                duplicate=wake_bytes[:-1]+b',"org_id":"'+org.encode()+b'"}'
                private(wc,duplicate);denied(lambda:invalid(wake_sha=sha256(duplicate).hexdigest()));private(wc,wake_bytes)
                assert not list(ledger.iterdir())

                context=ssl.create_default_context(cafile=str(cert));selected=[None];original=Handler.do_POST
                def simulated(self):
                    if selected[0] is not None:self.client_address=(selected[0],self.client_address[1],0,0)
                    return original(self)
                @contextmanager
                def server_for(login,actions=None):
                    bound=BoundOwnerProvider(cfg,OwnerIdentityProvider(login.sessions,updates=load_fixture_config(sc)),rows)
                    if actions is not None:bound.configure_bench_check(actions)
                    with BoundOwnerServer(cfg,"::1",0,TlsServerPolicy(cert,key),bound,login=login) as server:
                        thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                        def post(path,body,headers=None):
                            conn=http.client.HTTPSConnection("::1",server.server_port,context=context,timeout=5)
                            try:
                                conn.request("POST",path,encode_canonical(body),headers={"Content-Type":"application/json",**(headers or {})})
                                res=conn.getresponse();return res.status,json.loads(res.read())
                            finally:conn.close()
                        post.origin=f"https://[::1]:{server.server_port}"
                        try:yield post
                        finally:server.shutdown();thread.join(3)
                def connect(post,c):
                    selected[0]=peers[c];path=f"/owner-login/v1/{c}/devices/{devices[c]}"
                    code,ch=post(path+"/challenge",{});assert code==200
                    signature=keys[c].sign(b64decode(ch["message_b64"]),ec.ECDSA(hashes.SHA256()))
                    code,reply=post(path+"/complete",{"challenge_id":ch["challenge_id"],"signature_b64":b64encode(signature).decode(),
                        "password":password.reveal_text(),"otp":_otp(seed.reveal_bytes(),wall[0]//30)})
                    assert code==200,reply;token=reply["access_token"]
                    assert call(post,c,token,"enroll")[0]==200
                    code,reply=call(post,c,token,"session-open");assert code==200,reply
                    return token,reply["session"]
                def call(post,c,token,command,body=None):
                    path=f"/owner/v1/{c}/orgs/{org}/events/{event}/devices/{devices[c]}/{command}"
                    auth={"Authorization":"Bearer "+token};body=body or {}
                    code,ch=post("/owner-device/v1/challenge",{"path":path,"body_b64":b64encode(encode_canonical(body)).decode()},auth)
                    if code!=200:return code,ch
                    signature=keys[c].sign(b64decode(ch["message_b64"]),ec.ECDSA(hashes.SHA256()))
                    return post(path,body,{**auth,"X-LFC-Challenge-ID":ch["challenge_id"],"X-LFC-Signature":b64encode(signature).decode()})
                with patch.object(Handler,"do_POST",simulated):
                    login=reopen()
                    with server_for(login) as post:
                        t,s=connect(post,"windows")
                        assert call(post,"windows",t,"bench-check-review",{"session":s,"request_id":new_id()})[0]==403
                        assert not control.calls
                    login.close();wall[0]+=30
                    login=reopen()
                    with scope(login) as actions,server_for(login,actions) as post:
                        denied(invalid)  # exclusive local ledger writer
                        t,s=connect(post,"windows");request=new_id()
                        body={"session":s,"request_id":request}
                        assert call(post,"windows",t,"targets-list",{"session":s})[0]==403
                        assert call(post,"windows",t,"bench-check-queue",{**body,"review_digest":"0"*64})[0]==403
                        code,review=call(post,"windows",t,"bench-check-review",body)
                        assert code==200 and review["state"]=="previewed"
                        exact={**body,"review_digest":review["review_digest"]}
                        assert call(post,"windows",t,"bench-check-queue",{**exact,"target":"prod"})[0]==403
                        selected[0]=peers["android"]
                        assert call(post,"android",t,"bench-check-queue",exact)[0]==403
                        selected[0]=peers["windows"]
                        private(wp,b"x"*48)
                        assert call(post,"windows",t,"bench-check-queue",exact)[0]==403
                        private(wp,wake_proof)
                        code,receipt=call(post,"windows",t,"bench-check-queue",exact)
                        assert code==200 and receipt["state"]=="completed" and receipt["receipt"]["status"]=="queued"
                        assert receipt["activation_authorized"] is False and receipt["actions_dispatch_authorized"] is False
                        assert call(post,"windows",t,"bench-check-queue",exact)==(200,receipt) and control.calls==[request]
                        another={"session":s,"request_id":new_id()}
                        code,rev=call(post,"windows",t,"bench-check-review",another);assert code==200
                        wall[0]+=61
                        assert call(post,"windows",t,"bench-check-queue",{**another,"review_digest":rev["review_digest"]})[0]==403
                        assert control.calls==[request]
                    login=reopen();wall[0]+=30
                    with scope(login) as actions,server_for(login,actions) as post:
                        at,ase=connect(post,"android")
                        assert call(post,"android",at,"bench-check-queue",{"session":ase,"request_id":request,"review_digest":review["review_digest"]})[0]==403
                        body={"session":ase,"request_id":new_id()}
                        code,rev=call(post,"android",at,"bench-check-review",body);assert code==200
                        code,response=call(post,"android",at,"bench-check-queue",{**body,"review_digest":rev["review_digest"]})
                        assert code==200 and response["state"]=="completed"
                        assert control.calls==[request,body["request_id"]]
                        assert call(post,"android",at,"session-close",{"session":ase})[0]==200
                        assert call(post,"android",at,"bench-check-review",{"session":ase,"request_id":new_id()})[0]==403
                        assert actions.db.execute("SELECT count(*) FROM audit WHERE state='completed'").fetchone()==(2,)
                        if java_classes is not None:
                            wall[0]+=30
                            row=next(d for d in rows if d.device_id==devices["android"])
                            der=ssl.PEM_cert_to_DER_cert(cert.read_text());cert_sha=sha256(der).hexdigest()
                            record={"schema_version":1,"profile":"registered-owner-test-device","client":"android",
                                "origin":"https://[fd12::99]:39001","org":org,"event":event,"device":row.device_id,
                                "approved_ipv6":row.ipv6,"ca_b64":b64encode(der).decode(),"ca_sha256":cert_sha,
                                "spki_sha256":row.fingerprint,"registered_profile_sha256":pin}
                            (root/"registered-profile.json").write_bytes(encode_canonical(record))
                            (root/"native-config.json").write_bytes(encode_canonical({"actual_local_tls":post.origin,"ca_sha256":cert_sha,
                                "registered_profile_sha256":pin,"epoch":wall[0],"otp":_otp(seed.reveal_bytes(),wall[0]//30)}))
                            (root/"native-public.der").write_bytes(row.public_key_der)
                            private(root/"native-test-private.der",keys["android"].private_bytes(
                                serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                            subprocess.run(["java","-cp",str(java_classes),"lfc.owner.android.api.RegisteredOwnerWakeAndroidProbe",str(root)],
                                           check=True,timeout=60)
                            assert len(control.calls)==3
                            assert actions.db.execute("SELECT count(*) FROM audit WHERE state='completed'").fetchone()==(3,)
                assert all(not (p.is_file() and wake_proof in p.read_bytes()) for p in ledger.iterdir())
                db=ledger/"owner-bench-check.sqlite3";preserved=root/"preserved.sqlite3"
                db.rename(preserved)
                denied(invalid)
                assert not db.exists()
                preserved.rename(db)
                if artifact is not None:
                    cli=[sys.executable,str(artifact),"--foundation-candidate",str(candidate)]
                    for args in (["--registered-wake-config",str(wc),"doctor"],
                                 ["--registered-wake-config",str(wc),"owner-registered-status"]):
                        result=subprocess.run(cli+args,capture_output=True,timeout=10)
                        assert result.returncode==2 and b"all five" in result.stderr and not result.stdout
            finally:relay.shutdown();worker.join(3)
        print("Registered wake: explicit distinct config/pin/proofs, real P256/MFA+TLS review/queue both clients, stale/cross-client/tampered/duplicate/other-route denial, ledger restart passed; simulated approved peer only.")

if __name__=="__main__":run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None,sys.argv[3] if len(sys.argv)>3 else None)
