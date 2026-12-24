"""Actual registered scoped host sample over P-256/TLS, no worker/management claim."""
from base64 import b64encode,b64decode
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from unittest.mock import patch
import http.client,json,ssl,sys,subprocess,os

from cryptography import x509
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))


def run(candidate,artifact=None,approved_host=None):
    if artifact is not None:sys.path.insert(0,str(artifact))
    from lfc_owner.bootstrap import verified_foundation
    if artifact is not None:
        import lfc_owner
        assert str(lfc_owner.__file__).startswith(str(artifact)+"/")
    from bound_owner_connector import certificate
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-registered-diagnostics-") as td:
        from lfc_foundation.config import Config
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import SecretValue,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from lfc_owner.identity.sessions import CLIENTS
        from lfc_owner.identity.registered_login import RegisteredOwnerLogin,initialize,_otp
        from lfc_owner.identity.registered_diagnostics import RegisteredDiagnostics
        from lfc_owner.identity.provider import OwnerIdentityProvider
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.device_http import Handler,BoundOwnerServer
        from lfc_owner.updates.gateway import load_fixture_config
        root=Path(td);config=Config(profile="test")
        identity=root/"identity";status_root=root/"status";status_root.mkdir(mode=0o700)
        diag_root=root/"diagnostics";diag_root.mkdir(mode=0o700)
        host=approved_host if approved_host is not None else root/"host"
        if approved_host is None:host.mkdir(mode=0o700)
        org,event,actor,subject=(new_id() for _ in range(4))
        devices={c:new_id() for c in CLIENTS};peers={"windows":"fd12::10","android":"fd12::11"}
        keys={c:ec.generate_private_key(ec.SECP256R1()) for c in CLIENTS}
        rows=tuple(OwnerDevice(devices[c],actor,CLIENTS[c],peers[c],keys[c].public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)) for c in CLIENTS)
        password=SecretValue(b"synthetic long owner password");seed=SecretValue(bytes(range(32)))
        now=[1800000000];clock=lambda:now[0]
        pin=initialize(identity,actor,subject,org,event,rows,password,seed,confirm_test_only=True)
        cert,key=certificate(root,"device","::1")
        status_cert,_=certificate(status_root,"status","127.0.0.1")
        status_ca_sha=sha256(x509.load_pem_x509_certificate(status_cert.read_bytes()).public_bytes(serialization.Encoding.DER)).hexdigest()
        def private(path,raw):path.write_bytes(raw);path.chmod(0o600);return path
        proof=private(status_root/"proof",b"s"*48)
        sc=private(status_root/"config.json",encode_canonical({"org_id":org,"event_id":event,"origin":"https://127.0.0.1:1",
             "ca_file":status_cert.name,"read_proof":proof.name}))
        marker=host/"host-binding.json"
        if approved_host is None:
            private(marker,encode_canonical({"schema_version":1,"profile":"test","host":"linux-x86_64-cpython312",
                "host_root":str(host),"cache_root":str(root/"cache"),"runtime_root":str(root/"runtime"),
                "trusted_key_sha256":"a"*64,"bootstrap_manifest_sha256":"b"*64}))
        marker_bytes=marker.read_bytes()
        data={"schema_version":1,"profile":"test","org_id":org,"event_id":event,"owner_profile_sha256":pin,
              "status_config_sha256":sha256(sc.read_bytes()).hexdigest(),"status_ca_sha256":status_ca_sha,
              "host_root":str(host),"host_binding_sha256":sha256(marker_bytes).hexdigest()}
        dc=private(diag_root/"config.json",encode_canonical(data));original=dc.read_bytes();digest=sha256(original).hexdigest()
        def reopen():return RegisteredOwnerLogin.reopen(config,identity,pin,clock=clock)
        def denied(fn):
            try:fn()
            except (ValueError,OSError,RuntimeError):return
            raise AssertionError("Unreviewed diagnostic context accepted")
        def load(login,sha=digest):return RegisteredDiagnostics(config,login,dc,sha,sc)
        login=reopen();denied(lambda:load(login,"0"*64))
        for change in ({"event_id":new_id()},{"owner_profile_sha256":"0"*64},{"host_binding_sha256":"0"*64},
                       {"status_ca_sha256":"0"*64},{"host_root":str(identity)}):
            raw=encode_canonical({**data,**change});private(dc,raw)
            denied(lambda:load(login,sha256(raw).hexdigest()))
        private(dc,original)
        diag=load(login)
        # A changed proof or config invalidates the pinned capability before login.
        private(proof,b"t"*48);denied(diag.recheck);private(proof,b"s"*48)
        if approved_host is None:
            private(marker,marker_bytes+b" ");denied(diag.recheck);private(marker,marker_bytes)
            symlink=root/"link";symlink.symlink_to(host,target_is_directory=True)
            raw=encode_canonical({**data,"host_root":str(symlink)});private(dc,raw)
            denied(lambda:load(login,sha256(raw).hexdigest()));private(dc,original)
        login.close()
        context=ssl.create_default_context(cafile=str(cert));selected=[None];old=Handler.do_POST
        def simulate(self):
            if selected[0] is not None:self.client_address=(selected[0],self.client_address[1],0,0)
            return old(self)
        @contextmanager
        def server_for(login,diag=None):
            bound=BoundOwnerProvider(config,OwnerIdentityProvider(login.sessions,updates=load_fixture_config(sc)),rows)
            if diag is not None:bound.configure_registered_diagnostics(diag)
            with BoundOwnerServer(config,"::1",0,TlsServerPolicy(cert,key),bound,login=login) as server:
                thread=Thread(target=server.serve_forever,daemon=True);thread.start()
                def post(path,body,headers=None):
                    conn=http.client.HTTPSConnection("::1",server.server_port,context=context,timeout=5)
                    try:
                        conn.request("POST",path,encode_canonical(body),headers={"Content-Type":"application/json",**(headers or {})})
                        r=conn.getresponse();return r.status,json.loads(r.read())
                    finally:conn.close()
                post.origin=f"https://[::1]:{server.server_port}"
                try:yield post
                finally:server.shutdown();thread.join(3)
        def call(post,c,token,command,body=None):
            path=f"/owner/v1/{c}/orgs/{org}/events/{event}/devices/{devices[c]}/{command}"
            body=body or {};auth={"Authorization":"Bearer "+token}
            code,h=post("/owner-device/v1/challenge",{"path":path,"body_b64":b64encode(encode_canonical(body)).decode()},auth)
            if code!=200:return code,h
            signed=keys[c].sign(b64decode(h["message_b64"]),ec.ECDSA(hashes.SHA256()))
            return post(path,body,{**auth,"X-LFC-Challenge-ID":h["challenge_id"],"X-LFC-Signature":b64encode(signed).decode()})
        def connect(post,c):
            selected[0]=peers[c];base=f"/owner-login/v1/{c}/devices/{devices[c]}"
            code,ch=post(base+"/challenge",{});assert code==200
            signed=keys[c].sign(b64decode(ch["message_b64"]),ec.ECDSA(hashes.SHA256()))
            code,reply=post(base+"/complete",{"challenge_id":ch["challenge_id"],"signature_b64":b64encode(signed).decode(),
                 "password":password.reveal_text(),"otp":_otp(seed.reveal_bytes(),now[0]//30)})
            assert code==200;token=reply["access_token"]
            assert call(post,c,token,"enroll")[0]==200
            code,reply=call(post,c,token,"session-open");assert code==200
            return token,reply["session"]
        with patch.object(Handler,"do_POST",simulate):
            login=reopen()
            with server_for(login) as post:
                token,session=connect(post,"windows")
                assert call(post,"windows",token,"server-diagnostics",{"session":session,"target_id":event})[0]==403
            login.close();now[0]+=30
            login=reopen();diag=load(login);login.configure_diagnostics(diag)
            with server_for(login,diag) as post:
                a,sa=connect(post,"windows")
                from lfc_owner.identity.registered_login_http import require_bound_token
                require_bound_token(login,peers["windows"],a,f"/owner/v1/windows/orgs/{org}/events/{event}/devices/{devices['windows']}/server-diagnostics")
                p,row=login.sessions.require_server_action("windows",a,org,event,devices["windows"],sa,"owner.server.diagnostics")
                assert diag.report(row,event)["host_sample"]["status"]=="ready"
                code,report=call(post,"windows",a,"server-diagnostics",{"session":sa,"target_id":event})
                assert code==200 and set(report)=={"target_id","host_sample","worker_health_verified"}, (code,report)
                assert report["target_id"]==event and report["worker_health_verified"] is False
                sample=report["host_sample"];assert sample["org_id"]==org and sample["event_id"]==event and sample["status"]=="ready"
                assert "fixture_disk_free_bytes" in sample["metrics"] and "hostname" not in json.dumps(report)
                assert call(post,"windows",a,"server-diagnostics",{"session":sa,"target_id":new_id()})[0]==403
                assert call(post,"windows",a,"server-diagnostics",{"session":sa,"target_id":event,"path":"/"})[0]==403
                for command in ("targets-list","server-config-preview","bench-check-review","db-status","promotion-list"):
                    assert call(post,"windows",a,command,{"session":sa})[0]==403
                now[0]+=30;b,sb=connect(post,"android")
                assert call(post,"android",b,"server-diagnostics",{"session":sa,"target_id":event})[0]==403
                assert call(post,"android",b,"server-diagnostics",{"session":sb,"target_id":event})[0]==200
                assert call(post,"android",a,"server-diagnostics",{"session":sa,"target_id":event})[0]==403
                private(dc,encode_canonical({**data,"event_id":new_id()}))
                assert call(post,"android",b,"server-diagnostics",{"session":sb,"target_id":event})[0]==403
                private(dc,original)
                assert call(post,"android",b,"server-diagnostics",{"session":sb,"target_id":event})[0]==200
                assert call(post,"android",b,"session-close",{"session":sb})[0]==200
                assert call(post,"android",b,"server-diagnostics",{"session":sb,"target_id":event})[0]==403
            login.close()
        java_cp=os.environ.get("LFC_REGISTERED_DIAGNOSTICS_JAVA_CP")
        if java_cp:
            with patch.object(Handler,"do_POST",simulate):
                for enabled in (False,True):
                    now[0]+=30;login=reopen();diag=load(login) if enabled else None
                    if enabled:login.configure_diagnostics(diag)
                    with server_for(login,diag) as post:
                        selected[0]=peers["android"];row=next(r for r in rows if r.device_id==devices["android"])
                        der=x509.load_pem_x509_certificate(cert.read_bytes()).public_bytes(serialization.Encoding.DER)
                        ca_sha=sha256(der).hexdigest()
                        record={"schema_version":1,"profile":"registered-owner-test-device","client":"android",
                            "origin":"https://[fd12::99]:39001","org":org,"event":event,"device":row.device_id,
                            "approved_ipv6":row.ipv6,"ca_b64":b64encode(der).decode(),"ca_sha256":ca_sha,
                            "spki_sha256":row.fingerprint,"registered_profile_sha256":pin}
                        private(root/"registered-profile.json",encode_canonical(record))
                        private(root/"native-config.json",encode_canonical({"actual_local_tls":post.origin,
                            "ca_sha256":ca_sha,"registered_profile_sha256":pin,"epoch":now[0],"otp":_otp(seed.reveal_bytes(),now[0]//30)}))
                        private(root/"native-public.der",row.public_key_der)
                        private(root/"native-test-private.der",keys["android"].private_bytes(serialization.Encoding.DER,
                            serialization.PrivateFormat.PKCS8,serialization.NoEncryption()))
                        subprocess.run(["java","-cp",java_cp,"lfc.owner.android.api.RegisteredOwnerDiagnosticsAndroidProbe",
                            str(root),"enabled" if enabled else "disabled"],check=True,timeout=60)
                    login.close()
        assert marker.read_bytes()==marker_bytes
        if artifact is not None:
            for args in (["--registered-diagnostics-config",str(dc),"owner-registered-status"],
                         ["--registered-diagnostics-config",str(dc),"--registered-diagnostics-config-sha256",digest,"doctor"]):
                result=subprocess.run([sys.executable,str(artifact),"--foundation-candidate",str(candidate),*args],capture_output=True,timeout=10)
                assert result.returncode==2 and b"both independent" in result.stderr and not result.stdout
        print("PASS registered TEST pinned host sample; default denial, actual scoped P256/MFA+TLS both clients, no worker health, cross-client/target/session/config/revoke denial, host marker unchanged.")


if __name__=="__main__":run(Path(sys.argv[1]).resolve(),Path(sys.argv[2]).resolve() if len(sys.argv)>2 else None,
                             Path(sys.argv[3]).resolve() if len(sys.argv)>3 else None)
