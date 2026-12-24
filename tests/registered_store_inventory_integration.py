"""Actual selected TEST owning-store inventory via independent relay and P-256/MFA."""
from base64 import b64encode,b64decode
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import time,sleep
from unittest.mock import patch
import http.client,json,ssl,sys,subprocess,os

from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.asymmetric import ec

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))

def digest(raw):return sha256(raw).hexdigest()

def run(candidate,foundation,profile,status_config,report_config,store_config,store_key,host_sha,artifact=None,*,test_plan=None,portable=None):
    if artifact is not None:
        sys.path.insert(0,str(artifact))
        import lfc_owner
        assert str(lfc_owner.__file__).startswith(str(artifact)+"/")
    from lfc_owner.bootstrap import verified_foundation
    from bound_owner_connector import certificate
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-registered-store-inventory-") as td:
        from lfc_foundation.config import Config
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import SecretValue,TlsServerPolicy
        from lfc_foundation.values import new_id,encode_canonical
        from lfc_owner.identity.sessions import CLIENTS
        from lfc_owner.identity.registered_login import RegisteredOwnerLogin,initialize,_otp
        from lfc_owner.identity.registered_store_inventory import RegisteredStoreInventory
        from lfc_owner.identity.provider import OwnerIdentityProvider
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.device_http import Handler,BoundOwnerServer
        from lfc_owner.updates.gateway import load_fixture_config
        root=Path(td);config=Config(profile="test");scope=json.loads(store_config.read_bytes())
        org,event=scope["org_id"],scope["event_id"]
        actor,subject=new_id(),new_id()
        devices={c:new_id() for c in CLIENTS};peers={"windows":"fd12::10","android":"fd12::11"}
        keys={c:ec.generate_private_key(ec.SECP256R1()) for c in CLIENTS}
        rows=tuple(OwnerDevice(devices[c],actor,CLIENTS[c],peers[c],keys[c].public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)) for c in CLIENTS)
        password=SecretValue(b"synthetic long owner password");seed=SecretValue(bytes(range(32)))
        now=[int(time())-30];clock=lambda:now[0];identity=root/"identity"
        pin=initialize(identity,actor,subject,org,event,rows,password,seed,confirm_test_only=True)
        cert,key=certificate(root,"device","::1")
        ca=store_config.parent/scope["ca_file"];out=root/"inventory";out.mkdir(mode=0o700)
        cmd=[sys.executable,"-E",str(foundation/"scripts/operator/benchctl.py"),"--profile",str(profile),
             "owner-registered-store-inventory-plan","--expected-profile-sha256",digest(profile.read_bytes()),
             "--report-config",str(report_config),"--expected-report-config-sha256",digest(report_config.read_bytes()),
             "--store-config",str(store_config),"--expected-store-config-sha256",digest(store_config.read_bytes()),
             "--store-certificate-sha256",digest(ssl.PEM_cert_to_DER_cert(ca.read_text())),"--store-tls-key",str(store_key),
             "--status-config",str(status_config),"--expected-status-config-sha256",digest(status_config.read_bytes()),
             "--expected-host-binding-sha256",host_sha,"--registered-profile-root",str(identity),
             "--registered-profile-sha256",pin,"--output-dir",str(out)]
        if test_plan is None:
            reviewed=json.loads(subprocess.run(cmd,check=True,capture_output=True,timeout=30).stdout)
        else:
            reviewed=test_plan(out,org,event,pin,profile,status_config,report_config,store_config,ca,host_sha)
        cap=Path(reviewed["config"]);capsha=reviewed["config_sha256"]
        assert not reviewed["activated"]
        ctx=ssl.create_default_context(cafile=str(cert));selected=[None];old=Handler.do_POST
        def simulate(self):
            if selected[0] is not None:self.client_address=(selected[0],self.client_address[1],0,0)
            return old(self)
        def reopen():return RegisteredOwnerLogin.reopen(config,identity,pin,clock=clock)
        @contextmanager
        def server_for(login,inventory=None):
            bound=BoundOwnerProvider(config,OwnerIdentityProvider(login.sessions,updates=load_fixture_config(status_config)),rows)
            if inventory is not None:bound.configure_registered_store_inventory(inventory)
            with BoundOwnerServer(config,"::1",0,TlsServerPolicy(cert,key),bound,login=login) as server:
                t=Thread(target=server.serve_forever,daemon=True);t.start()
                def post(path,body,headers=None):
                    conn=http.client.HTTPSConnection("::1",server.server_port,context=ctx,timeout=12)
                    try:
                        conn.request("POST",path,encode_canonical(body),headers={"Content-Type":"application/json",**(headers or {})})
                        r=conn.getresponse();return r.status,json.loads(r.read())
                    finally:conn.close()
                post.origin=f"https://[::1]:{server.server_port}"
                try:yield post
                finally:server.shutdown();t.join(3)
        def path(c,command):return f"/owner/v1/{c}/orgs/{org}/events/{event}/devices/{devices[c]}/{command}"
        def call(post,c,token,command,body=None,replay=False):
            body={} if body is None else body;route=path(c,command);auth={"Authorization":"Bearer "+token}
            code,h=post("/owner-device/v1/challenge",{"path":route,"body_b64":b64encode(encode_canonical(body)).decode()},auth)
            if code!=200:return code,h
            sig=keys[c].sign(b64decode(h["message_b64"]),ec.ECDSA(hashes.SHA256()))
            headers={**auth,"X-LFC-Challenge-ID":h["challenge_id"],"X-LFC-Signature":b64encode(sig).decode()}
            result=post(route,body,headers)
            if replay:assert post(route,body,headers)[0]==403
            return result
        def connect(post,c):
            selected[0]=peers[c];base=f"/owner-login/v1/{c}/devices/{devices[c]}"
            code,ch=post(base+"/challenge",{});assert code==200
            sig=keys[c].sign(b64decode(ch["message_b64"]),ec.ECDSA(hashes.SHA256()))
            code,r=post(base+"/complete",{"challenge_id":ch["challenge_id"],"signature_b64":b64encode(sig).decode(),
                    "password":password.reveal_text(),"otp":_otp(seed.reveal_bytes(),now[0]//30)})
            assert code==200,r
            token=r["access_token"];assert call(post,c,token,"enroll")[0]==200
            code,r=call(post,c,token,"session-open");assert code==200
            return token,r["session"]
        def view(session):return {"session":session,"inventory_view":"owning-stores","target_id":event}
        with patch.object(Handler,"do_POST",simulate):
            login=reopen()
            with server_for(login) as post:
                a,sa=connect(post,"windows")
                assert call(post,"windows",a,"db-status",view(sa))[0]==403
            login.close();now[0]=max(now[0]+30,int(time()));login=reopen()
            try:RegisteredStoreInventory(config,login,cap,"0"*64,status_config,report_config,store_config);raise AssertionError("Wrong capability accepted")
            except ValueError:pass
            inventory=RegisteredStoreInventory(config,login,cap,capsha,status_config,report_config,store_config);login.configure_store_inventory(inventory)
            with server_for(login,inventory) as post:
                now[0]=max(now[0],int(time()))
                a,sa=connect(post,"windows")
                # The host relay timestamps actual wall time. Keep the test
                # clock aligned before the exact checked request, not the
                # earlier costly profile/PKI preparation timestamp.
                now[0]=max(now[0],int(time()))
                _,session=login.sessions.require_store_inventory_read("windows",a,org,event,devices["windows"],sa)
                assert inventory.inventory(session,event)["inventory"]["status"]=="available"
                now[0]=max(now[0],int(time()))
                code,row=call(post,"windows",a,"db-status",view(sa),replay=True)
                assert code==200,(code,row)
                assert set(row)=={"target_id","inventory"} and row["target_id"]==event
                assert row["inventory"]["status"]=="available" and row["inventory"]["generation"]=="recovery"
                assert row["inventory"]["stores"]["staff"]["latest_migration"]==19
                assert row["inventory"]["stores"]["reg"]["latest_migration"]==14
                assert row["inventory"]["read_only"] and not row["inventory"]["operations_enabled"] and not row["inventory"]["live_health_checked"]
                assert call(post,"windows",a,"session-status",{"session":sa})[0]==200
                for wrong in ({**view(sa),"target_id":new_id()},{**view(sa),"path":"/etc"},{**view(sa),"inventory_view":"raw"}):
                    assert call(post,"windows",a,"db-status",wrong)[0]==403
                assert call(post,"windows",a,"db-status",{"session":sa})[0]==403
                assert call(post,"windows",a,"db-preview",{"session":sa,"target_id":event})[0]==403
                now[0]=max(now[0]+30,int(time()));b,sb=connect(post,"android")
                assert call(post,"android",b,"db-status",view(sb))[0]==200
                assert call(post,"android",b,"db-status",view(sa))[0]==403
                assert call(post,"android",a,"db-status",view(sa))[0]==403
                proof_path=store_config.parent/scope["store_proof"];old_proof=proof_path.read_bytes()
                proof_path.write_bytes(b"x"*48)
                try:assert call(post,"android",b,"db-status",view(sb))[0]==403
                finally:proof_path.write_bytes(old_proof)
                assert call(post,"android",b,"db-status",view(sb))[0]==200
                assert call(post,"android",b,"session-close",{"session":sb})[0]==200
                assert call(post,"android",b,"db-status",view(sb))[0]==403
            login.close()
        if portable:
            jar=portable[0]
            # Compile the actual native API/protocol probe from current exact
            # client source and use the independently pinned portable JAR.
            native=ROOT/"native/windows";binary=root/"windows-probe"
            sources=["api/client.cpp","api/level0.cpp","api/bench_check.cpp","api/operation_journal.cpp","api/presentation.cpp",
                     "api/resource_views.cpp","api/json.cpp","api/transport_common.cpp","api/update_status.cpp","api/host_sample.cpp",
                     "api/report_view.cpp","api/store_inventory_view.cpp","connector/owner_device_proof.cpp","connector/bound_transport.cpp"]
            subprocess.run(["g++","-std=c++20","-Wall","-Wextra","-Werror","-O0",*(str(native/x) for x in sources),
                            str(ROOT/"tests/bound_owner_windows_probe.cpp"),"-lcurl","-lcrypto","-o",str(binary)],check=True,timeout=500)
            classes=root/"java-probe";classes.mkdir()
            subprocess.run(["java","-m","jdk.compiler/com.sun.tools.javac.Main","-Xlint:all","-Werror","-cp",str(jar),"-d",str(classes),
                            str(ROOT/"tests/RegisteredOwnerInventoryAndroidProbe.java")],check=True,timeout=60)
            from cryptography import x509
            der=x509.load_pem_x509_certificate(cert.read_bytes()).public_bytes(serialization.Encoding.DER)
            ca_sha=digest(der)
            for client in ("windows","android"):
                for enabled in (False,True):
                    # Independent synthetic owner identity for each test, real
                    # clock and OTP. No clock bypass or repeated real enrollment.
                    native_root=root/(client+str(enabled));native_root.mkdir(mode=0o700)
                    actor_id,subject_id=new_id(),new_id();native_keys={c:ec.generate_private_key(ec.SECP256R1()) for c in CLIENTS}
                    native_rows=tuple(OwnerDevice(new_id(),actor_id,CLIENTS[c],peers[c],native_keys[c].public_key().public_bytes(
                          serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)) for c in CLIENTS)
                    identity_root=native_root/"identity";npin=initialize(identity_root,actor_id,subject_id,org,event,native_rows,password,seed,confirm_test_only=True)
                    nl=RegisteredOwnerLogin.reopen(config,identity_root,npin)
                    adapter=BoundOwnerProvider(config,OwnerIdentityProvider(nl.sessions,updates=load_fixture_config(status_config)),native_rows)
                    if enabled:
                        plan_dir=native_root/"plan";plan_dir.mkdir(mode=0o700);pcmd=cmd.copy()
                        for flag,value in (("--registered-profile-root",str(identity_root)),("--registered-profile-sha256",npin),("--output-dir",str(plan_dir))):
                            pcmd[pcmd.index(flag)+1]=value
                        if test_plan is None:plan=json.loads(subprocess.run(pcmd,check=True,capture_output=True,timeout=30).stdout)
                        else:plan=test_plan(plan_dir,org,event,npin,profile,status_config,report_config,store_config,ca,host_sha)
                        nr=RegisteredStoreInventory(config,nl,Path(plan["config"]),plan["config_sha256"],status_config,report_config,store_config)
                        nl.configure_store_inventory(nr);adapter.configure_registered_store_inventory(nr)
                    row=next(r for r in native_rows if r.audience==CLIENTS[client])
                    with patch.object(Handler,"do_POST",simulate),BoundOwnerServer(config,"::1",0,TlsServerPolicy(cert,key),adapter,login=nl) as srv:
                        th=Thread(target=srv.serve_forever,daemon=True);th.start();selected[0]=peers[client]
                        try:
                            fixture=native_root/"probe";fixture.mkdir(mode=0o700)
                            origin=f"https://[::1]:{srv.server_port}"
                            # Avoid generating a code just before its real 30-second expiry.
                            if int(time())%30>24:sleep(31-int(time())%30)
                            epoch=int(time());otp=_otp(seed.reveal_bytes(),epoch//30)
                            profile_record={"schema_version":1,"profile":"registered-owner-test-device","client":client,
                                "origin":"https://[fd12::99]:39001","org":org,"event":event,"device":row.device_id,
                                "approved_ipv6":row.ipv6,"ca_b64":b64encode(der).decode(),"ca_sha256":ca_sha,
                                "spki_sha256":row.fingerprint,"registered_profile_sha256":npin}
                            private_key=native_keys[client].private_bytes(serialization.Encoding.DER,serialization.PrivateFormat.PKCS8,serialization.NoEncryption())
                            if client=="windows":
                                files={"profile.json":encode_canonical(profile_record),"independent.txt":ca_sha.encode(),
                                    "profile-pin.txt":npin.encode(),"origin.txt":origin.encode(),"otp.txt":otp.encode(),
                                    "public.der":row.public_key_der,"test-private.der":private_key}
                            else:
                                files={"registered-profile.json":encode_canonical(profile_record),"native-config.json":encode_canonical(
                                    {"actual_local_tls":origin,"ca_sha256":ca_sha,"registered_profile_sha256":npin,"epoch":epoch,"otp":otp}),
                                    "native-public.der":row.public_key_der,"native-test-private.der":private_key}
                            for name,raw in files.items():
                                fd=os.open(fixture/name,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o600)
                                with os.fdopen(fd,"wb") as f:f.write(raw)
                            expected=[]
                            if client=="windows":
                                subprocess.run([str(binary),str(fixture),"registered-inventory" if enabled else "registered-no-inventory",*expected],check=True,timeout=60)
                            else:
                                subprocess.run(["java","-cp",os.pathsep.join((str(classes),str(jar))),
                                                "lfc.owner.android.api.RegisteredOwnerInventoryAndroidProbe",str(fixture),"enabled" if enabled else "disabled",*expected],check=True,timeout=60)
                        finally:srv.shutdown();th.join(3);nl.close()
            print("PASS: both native portable protocol probes used actual TLS/MFA with separate default-denied and enabled inventory, no physical install.",flush=True)
        label="actual selected signed host" if test_plan is None else "synthetic isolated TLS fixture (no signed host or plan proof)"
        print(f"PASS: {label} store inventory and both registered P-256/MFA session scopes; wrong scope/session/peer/config/replay/operation denied.",flush=True)


if __name__=="__main__":
    a=sys.argv[1:]
    run(*(Path(x).resolve() for x in a[:7]),a[7],Path(a[8]).resolve() if len(a)>8 else None,portable=[Path(a[9]).resolve()] if len(a)>9 else None)
