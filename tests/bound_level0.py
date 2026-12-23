"""Current bound master commands, actual P-256 proof; no real ULA device or deployment."""
from base64 import b64encode
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
from time import time
import http.client
import ssl
import subprocess
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(foundation,prior,previous_key,release,release_key):
    with verified_foundation(foundation),TemporaryDirectory() as temp:
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.config import Config
        from lfc_foundation.identity import IdentityError
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import encode_canonical,new_id
        from lfc_owner.identity.fixture import owner_fixture
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.identity.device_admin import DeviceAdministration
        from lfc_owner.level0.releases import VerifiedRelease
        from lfc_owner.level0.promotion import PromotionActions
        from lfc_owner.device_http import BoundOwnerServer

        root=Path(temp);cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-keyout",str(key),"-out",str(cert),"-days","1",
            "-subj","/CN=synthetic-bound-level0","-addext","subjectAltName=IP:127.0.0.1,IP:::1",
            "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600);config=Config(profile="test");tls=TlsServerPolicy(cert,key)
        with owner_fixture(config,tls) as (provider,metadata):
            sessions=provider.sessions;org,event=metadata["org_id"],metadata["event_id"]
            inventory=[];entries={}
            def entry(client,peer):
                token=Path(metadata["proof_files"][client]).read_text().strip()
                p=sessions.validators[client].authenticate(token)
                private=ec.generate_private_key(ec.SECP256R1());der=private.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)
                device=OwnerDevice(new_id(),p.actor_id,f"lfc-owner-{client}-api",peer,der)
                return device,token,private
            for client,peer in (("windows","fd12::10"),("android","fd12::11")):
                entries[client]=entry(client,peer);inventory.append(entries[client][0])
            newcomer,new_token,new_private=entry("windows","fd12::12")
            bound=BoundOwnerProvider(config,provider,inventory)
            device_admin=DeviceAdministration(bound,root/"devices",(newcomer,))
            baseline=VerifiedRelease(prior,previous_key.read_bytes(),"linux-x86_64-cpython312",clock=time,known_good=True)
            candidate=VerifiedRelease(release,release_key.read_bytes(),"linux-x86_64-cpython312",clock=time)
            promotions=PromotionActions(config,root/"promotions",org,event,baseline,candidate)
            def path(d,command):
                client=d.audience.split("-")[2]
                return f"/owner/v1/{client}/orgs/{org}/events/{event}/devices/{d.device_id}/{command}"
            def invoke(d,token,private,command,body):
                target=path(d,command);raw=encode_canonical(body);challenge=bound.challenge(d.ipv6,token,target,raw)
                signature=private.sign(challenge.message,ec.ECDSA(hashes.SHA256()))
                return bound.invoke(d.ipv6,token,target,raw,challenge.challenge_id,signature)
            try:
                bound.configure_level0(devices=device_admin,promotions=promotions)
                secrets={}
                for client,(d,token,private) in entries.items():
                    assert invoke(d,token,private,"enroll",{})==(200,{"state":"enrolled"})
                    secrets[client]=invoke(d,token,private,"session-open",{})[1]["session"]
                def call(client,command,**kwargs):
                    d,token,private=entries[client]
                    return invoke(d,token,private,command,{"session":secrets[client],**kwargs})
                d,token,private=entries["windows"]
                assert provider.invoke(path(d,"device-admin-list"),token,{"session":secrets["windows"]})[0]==404
                assert provider.invoke(path(d,"promotion-list"),token,{"session":secrets["windows"]})[0]==404
                assert call("windows","device-admin-list")[1]["candidates"][0]["device_id"]==newcomer.device_id
                p=call("windows","device-admin-preview",operation_id=new_id(),target_id=newcomer.device_id,action="add")[1]
                exact={"operation_id":p["operation_id"],"digest":p["digest"]}
                assert call("android","device-admin-approve",**exact)[0]==403
                assert call("windows","device-admin-execute",**exact)[0]==403
                assert call("windows","device-admin-approve",**exact)[0]==200
                assert call("windows","device-admin-execute",**exact)[1]["state"]=="completed"
                assert invoke(newcomer,new_token,new_private,"enroll",{})[0]==200
                assert invoke(newcomer,new_token,new_private,"session-open",{})[0]==200
                p=call("windows","device-admin-preview",operation_id=new_id(),target_id=newcomer.device_id,action="remove")[1]
                exact={"operation_id":p["operation_id"],"digest":p["digest"]}
                assert call("windows","device-admin-approve",**exact)[0]==200
                assert call("windows","device-admin-execute",**exact)[1]["state"]=="completed"
                assert not bound.allows_peer(newcomer.ipv6)
                try:bound.challenge(newcomer.ipv6,new_token,path(newcomer,"enroll"),b"{}")
                except IdentityError:pass
                else:raise AssertionError("Removed key still allowed")
                assert call("android","promotion-list")[1]["simulation_only"] is True
                assert call("windows","promotion-preview",operation_id=new_id(),target="website",direction="promote")[0]==403
                for target,client in (("main-server","windows"),("website","android"),("staff-windows","windows"),("ordinary-android","android")):
                    code,p=call(client,"promotion-preview",operation_id=new_id(),target=target,direction="promote")
                    assert code==200
                    exact={"operation_id":p["operation_id"],"digest":p["digest"]}
                    assert call(client,"promotion-execute",**exact)[0]==403
                    assert call("android" if client=="windows" else "windows","promotion-approve",**exact)[0]==403
                    assert call(client,"promotion-approve",**exact)[0]==200
                    code,result=call(client,"promotion-execute",**exact)
                    assert code==200 and result["state"]=="completed" and result["after"]["production_install_allowed"] is False
                assert all(row["compatible"] for row in call("windows","promotion-list")[1]["targets"])
                # Real socket observes ::1, not the synthetic approved ULA.
                with BoundOwnerServer(config,"::1",0,tls,bound) as listener:
                    thread=Thread(target=listener.serve_forever,daemon=True);thread.start()
                    try:
                        for command in ("promotion-list","device-admin-list"):
                            envelope=encode_canonical({"path":path(d,command),"body_b64":b64encode(encode_canonical({"session":secrets["windows"]})).decode()})
                            con=http.client.HTTPSConnection("::1",listener.server_port,context=ssl.create_default_context(cafile=str(cert)),timeout=4)
                            try:
                                con.request("POST","/owner-device/v1/challenge",envelope,{"Authorization":"Bearer "+token,"Content-Type":"application/json","X-Forwarded-For":d.ipv6})
                                assert con.getresponse().status==403
                            finally:con.close()
                    finally:listener.shutdown();thread.join(3)
            finally:device_admin.close();promotions.close()
    print("Bound Master Level 0 exact device add/revoke and four independent manual promotion routes; unbound and IPv6 spoof denied. Synthetic ULA only.")

if __name__=="__main__":run(*(Path(value).absolute() for value in sys.argv[1:6]))
