"""Actual registered owner synthetic MFA, TLS and status-only session integration."""
from base64 import b64encode,b64decode
from contextlib import contextmanager
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
from hashlib import sha256
import http.client,json,ssl,subprocess,sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))


def run(candidate,artifact=None,java_classes=None):
    if artifact is not None:sys.path.insert(0,str(artifact))
    from lfc_owner.bootstrap import verified_foundation
    if artifact is not None:
        import lfc_owner
        assert str(lfc_owner.__file__).startswith(str(artifact)+"/")
    from bound_owner_connector import certificate
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-registered-owner-") as td:
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.config import Config
        from lfc_foundation.ecosystem.engine import HostUpdater,TestHostRuntime
        from lfc_foundation.ecosystem.status_server import TestStatusServer
        from lfc_foundation.ecosystem.transport import FixedTlsSource
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from lfc_owner.identity.registered_login import RegisteredOwnerLogin,initialize,_otp
        from lfc_owner.identity.sessions import CLIENTS
        from lfc_owner.identity.provider import OwnerIdentityProvider
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.device_http import BoundOwnerServer,Handler
        from lfc_owner.updates.gateway import UpdateStatusGateway
        cfg=Config(profile="test");root=Path(td);identity=root/"identity"
        actor,subject,org,event=(new_id() for _ in range(4))
        devices={client:new_id() for client in CLIENTS}
        peers={"windows":"fd12::10","android":"fd12::11"}
        keys={c:ec.generate_private_key(ec.SECP256R1()) for c in CLIENTS}
        rows=tuple(OwnerDevice(devices[c],actor,CLIENTS[c],peers[c],keys[c].public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)) for c in CLIENTS)
        extra_key=ec.generate_private_key(ec.SECP256R1())
        extra=OwnerDevice(new_id(),actor,CLIENTS["windows"],"fd12::12",
            extra_key.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo))
        rows+=(extra,)
        password=SecretValue(b"synthetic long owner password")
        seed=SecretValue(bytes(range(32)));wall=[1800000000];ticks=[100.0]
        clock=lambda:wall[0];tick=lambda:ticks[0]
        def denies(fn):
            try:fn()
            except (ValueError,OSError):return
            raise AssertionError("Unsafe owner login accepted")
        denies(lambda:initialize(identity,actor,subject,org,event,rows,password,seed))
        pin=initialize(identity,actor,subject,org,event,rows,password,seed,confirm_test_only=True)
        denies(lambda:initialize(identity,actor,subject,org,event,rows,password,seed,confirm_test_only=True))
        denies(lambda:RegisteredOwnerLogin.reopen(cfg,identity,"0"*64,clock=clock,tick=tick))
        def reopen():return RegisteredOwnerLogin.reopen(cfg,identity,pin,clock=clock,tick=tick)
        login=reopen()
        # Wrong key/peer, expired and replaced challenges consume no MFA.
        def response(c,challenge,key=None,pw=password,otp=None):
            return login.login(c,devices[c],peers[c],challenge.identifier,(key or keys[c]).sign(challenge.message,ec.ECDSA(hashes.SHA256())),pw,otp or _otp(seed.reveal_bytes(),wall[0]//30))
        denies(lambda:login.start("windows",devices["windows"],peers["android"]))
        denies(lambda:login.start("android",devices["windows"],peers["windows"]))
        ch=login.start("windows",devices["windows"],peers["windows"])
        denies(lambda:response("windows",ch,key=keys["android"]))
        denies(lambda:response("windows",ch))
        ch=login.start("windows",devices["windows"],peers["windows"]);ticks[0]+=61
        denies(lambda:response("windows",ch))
        # Actual individual bad password attempts persist across reopen.
        for _ in range(5):
            ch=login.start("windows",devices["windows"],peers["windows"])
            denies(lambda:response("windows",ch,pw=SecretValue(b"synthetic wrong owner password")))
        login.close();login=reopen()
        ch=login.start("windows",devices["windows"],peers["windows"])
        denies(lambda:response("windows",ch))
        wall[0]+=121;ticks[0]+=121
        cert,key=certificate(root,"local","::1");internal_cert,internal_key=certificate(root,"status","127.0.0.1")
        # Independently owned, genuinely journal-backed status server. Fresh empty
        # TEST host status is not a live-health claim; no network fetch or activation.
        host=HostUpdater(cfg,root/"host",FixedTlsSource("https://127.0.0.1:1","bench-fixture-test",TlsClientPolicy()),
                         bytes(range(32)),"bench-fixture-test","linux-x86_64-cpython312",TestHostRuntime(),clock=clock)
        proof=SecretValue(b"synthetic-status-proof-token-1234567890")
        status=TestStatusServer(host,proof,TlsServerPolicy(internal_cert,internal_key),org,event,profile="test",clock=clock)
        status_thread=Thread(target=status.serve_forever,daemon=True);status_thread.start()
        updates=UpdateStatusGateway(org,event,f"https://127.0.0.1:{status.server_port}",TlsClientPolicy(ca_file=internal_cert),lambda:proof,clock=clock)
        context=ssl.create_default_context(cafile=str(cert))
        selected=[None]
        original=Handler.do_POST
        def simulated(self):
            # Only test transport replaces observed peer on ::1; no request header used.
            if selected[0] is not None:self.client_address=(selected[0],self.client_address[1],0,0)
            return original(self)
        @contextmanager
        def server_for(active):
            bound=BoundOwnerProvider(cfg,OwnerIdentityProvider(active.sessions,updates=updates),rows)
            with BoundOwnerServer(cfg,"::1",0,TlsServerPolicy(cert,key),bound,login=active) as server:
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                def post(path,body,headers=None):
                    conn=http.client.HTTPSConnection("::1",server.server_port,context=context,timeout=4)
                    try:
                        conn.request("POST",path,encode_canonical(body),headers={"Content-Type":"application/json",**(headers or {})})
                        res=conn.getresponse();return res.status,json.loads(res.read())
                    finally:conn.close()
                post.origin=f"https://[::1]:{server.server_port}"
                try:yield post
                finally:server.shutdown();thread.join(3)
        def login_path(c,command):return f"/owner-login/v1/{c}/devices/{devices[c]}/{command}"
        def connect(post,c,password_text="synthetic long owner password",otp=None):
            code,reply=post(login_path(c,"challenge"),{})
            assert code==200,reply
            signature=keys[c].sign(b64decode(reply["message_b64"]),ec.ECDSA(hashes.SHA256()))
            return post(login_path(c,"complete"),{"challenge_id":reply["challenge_id"],"signature_b64":b64encode(signature).decode(),
                "password":password_text,"otp":otp or _otp(seed.reveal_bytes(),wall[0]//30)})
        def bound_call(post,c,token,command,body=None):
            path=f"/owner/v1/{c}/orgs/{org}/events/{event}/devices/{devices[c]}/{command}"
            raw=encode_canonical(body or {})
            auth={"Authorization":"Bearer "+token}
            code,reply=post("/owner-device/v1/challenge",{"path":path,"body_b64":b64encode(raw).decode()},auth)
            if code!=200:return code,reply
            signature=keys[c].sign(b64decode(reply["message_b64"]),ec.ECDSA(hashes.SHA256()))
            return post(path,body or {},{**auth,"X-LFC-Challenge-ID":reply["challenge_id"],"X-LFC-Signature":b64encode(signature).decode()})
        try:
            with patch.object(Handler,"do_POST",simulated),server_for(login) as post:
                selected[0]=None
                assert post(login_path("windows","challenge"),{})[0]==403 # actual loopback denied, no IPv6 fallback
                selected[0]=peers["windows"]
                assert post(login_path("windows","challenge"),{},{"X-Forwarded-For":peers["windows"]})[0]==403
                assert post(login_path("windows","challenge"),{},{"Origin":"https://synthetic.invalid"})[0]==403
                code,reply=connect(post,"windows");assert code==200,reply
                token=reply["access_token"]
                denies(lambda:login.authorize_token("windows",extra.device_id,extra.ipv6,token))
                assert bound_call(post,"windows",token,"enroll")[0]==200
                code,reply=bound_call(post,"windows",token,"session-open");assert code==200,reply;session=reply["session"]
                assert bound_call(post,"windows",token,"session-status",{"session":session})[0]==200
                code,report=bound_call(post,"windows",token,"update-status",{"session":session})
                assert code==200 and report["update"]["journal_result"]=="not-started" and not report["update"]["live_health_verified"]
                with host.locked() as acquired:
                    assert acquired
                    code,report=bound_call(post,"windows",token,"update-status",{"session":session})
                    assert code==200 and report["update"]["status"]=="busy"
                assert bound_call(post,"windows",token,"targets-list",{"session":session})[0]==403
                selected[0]=peers["android"]
                assert bound_call(post,"android",token,"enroll")[0]==403
                assert connect(post,"android")[0]==403 # TOTP consumed across clients
                wall[0]+=30;ticks[0]+=30
                code,reply=connect(post,"android");assert code==200,reply;atoken=reply["access_token"]
                assert bound_call(post,"android",atoken,"enroll")[0]==200
                code,reply=bound_call(post,"android",atoken,"session-open");assert code==200
                asession=reply["session"]
                assert bound_call(post,"android",atoken,"session-status",{"session":asession})[0]==200
                assert bound_call(post,"android",atoken,"session-close",{"session":asession})[0]==200
                assert bound_call(post,"android",atoken,"session-open")[0]==403 # fresh MFA required
            login.close();previous_token=token;login=reopen()
            # Stable public identity and registered key survive server restart;
            # old bearer and current previously used TOTP do not.
            with patch.object(Handler,"do_POST",simulated),server_for(login) as post:
                selected[0]=peers["windows"]
                assert bound_call(post,"windows",previous_token,"enroll")[0]==403
                assert connect(post,"windows")[0]==403
                wall[0]+=30;ticks[0]+=30
                code,reply=connect(post,"windows");assert code==200,reply
                assert bound_call(post,"windows",reply["access_token"],"enroll")[0]==200
                assert not any(previous_token.encode() in p.read_bytes() for p in identity.iterdir() if p.is_file())
                new_token=reply["access_token"]
                original_profile=(identity/"profile.json").read_bytes()
                (identity/"profile.json").write_bytes(original_profile+b" ")
                assert bound_call(post,"windows",new_token,"session-open")[0]==403
                (identity/"profile.json").write_bytes(original_profile)
                wall[0]+=301;ticks[0]+=301
                assert bound_call(post,"windows",new_token,"session-open")[0]==403
                if java_classes is not None:
                    selected[0]=peers["android"]
                    row=next(d for d in rows if d.device_id==devices["android"])
                    ca_der=ssl.PEM_cert_to_DER_cert(cert.read_text());ca_sha=sha256(ca_der).hexdigest()
                    record={"schema_version":1,"profile":"registered-owner-test-device","client":"android",
                        "origin":"https://[fd12::99]:39001","org":org,"event":event,"device":row.device_id,
                        "approved_ipv6":row.ipv6,"ca_b64":b64encode(ca_der).decode(),"ca_sha256":ca_sha,
                        "spki_sha256":row.fingerprint,"registered_profile_sha256":pin}
                    (root/"registered-profile.json").write_bytes(encode_canonical(record))
                    (root/"native-config.json").write_bytes(encode_canonical({"actual_local_tls":post.origin,"ca_sha256":ca_sha,
                        "registered_profile_sha256":pin,"epoch":wall[0],"otp":_otp(seed.reveal_bytes(),wall[0]//30)}))
                    (root/"native-public.der").write_bytes(row.public_key_der)
                    private_path=root/"native-test-private.der"
                    private_path.write_bytes(keys["android"].private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                    private_path.chmod(0o600)
                    subprocess.run(["java","-cp",str(java_classes),"lfc.owner.android.api.RegisteredOwnerAndroidProbe",str(root)],check=True,timeout=60)
            if artifact is not None:
                config_file=root/"config.json";config_file.write_bytes(encode_canonical({"schema_version":1,"profile":"test","log_level":"INFO"}))
                ca_digest=sha256(ssl.PEM_cert_to_DER_cert(cert.read_text())).hexdigest()
                result=subprocess.run([sys.executable,str(artifact),"--foundation-candidate",str(candidate),"--config",str(config_file),
                    "--port","39001","--test-device-bind-ipv6","::1","--test-device-tls-cert",str(cert),"--test-device-tls-key",str(key),
                    "--registered-profile-root",str(identity),"--registered-profile-sha256",pin,"--registered-tls-cert-sha256",ca_digest,
                    "--test-update-status-config",str(root/"not-an-approved-config.json"),"owner-registered-status"],capture_output=True,timeout=10)
                assert result.returncode==2 and b"OWNER_START_FAILED" in result.stderr and not result.stdout
        finally:login.close();status.shutdown();status_thread.join(3);status.server_close()
        print("Registered synthetic owner stable profile / password + TOTP + P-256 challenge, persistent lock/replay, exact private TLS status, busy/denial/logout/restart verified. Actual ::1 denied, approved peer simulated in test only.")


if __name__=="__main__":run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None,Path(sys.argv[3]).resolve() if len(sys.argv)>3 else None)
