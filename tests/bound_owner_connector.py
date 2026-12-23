"""Actual owning synthetic provider through registered device gate; actual ::1 TLS denial."""
from base64 import b64encode
from pathlib import Path
from subprocess import run,Popen,PIPE
from tempfile import TemporaryDirectory
from threading import Thread
import http.client
import json
import os
import select
import ssl
import sys

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation


def certificate(root,name,san):
    cert,key=root/(name+".pem"),root/(name+".key")
    run(["openssl","req","-x509","-newkey","rsa:2048","-nodes","-sha256","-keyout",str(key),"-out",str(cert),
         "-days","1","-subj","/CN=LFC synthetic owner bound","-addext","subjectAltName=IP:"+san,
         "-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
    key.chmod(0o600)
    return cert,key


def main(candidate):
    with verified_foundation(candidate),TemporaryDirectory(prefix="lfc-owner-bound-") as td:
        from cryptography.hazmat.primitives import hashes,serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.config import Config
        from lfc_foundation.identity import IdentityError
        from lfc_foundation.security import TlsServerPolicy
        from lfc_foundation.values import encode_canonical,new_id
        from lfc_owner.identity.fixture import owner_fixture
        from lfc_owner.identity.bound_inventory import load_inventory
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.device_http import BoundOwnerServer
        root=Path(td);cert,key=certificate(root,"internal","127.0.0.1")
        v6cert,v6key=certificate(root,"outer","::1")
        config=Config(profile="test")
        private={name:ec.generate_private_key(ec.SECP256R1()) for name in ("windows","android")}
        devices={name:new_id() for name in private}
        peers={"windows":"fd12::10","android":"fd12::11"}
        records=[{"client":name,"device_id":devices[name],"ipv6":peers[name],"spki_b64":b64encode(k.public_key().public_bytes(
            serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode("ascii")} for name,k in private.items()]
        inventory=root/"inventory.json";inventory.write_text(json.dumps({"schema_version":1,"devices":records}));inventory.chmod(0o600)
        with owner_fixture(config,TlsServerPolicy(cert,key)) as (provider,metadata):
            proofs={name:Path(path).read_text() for name,path in metadata["proof_files"].items()}
            approved=load_inventory(inventory,provider,metadata)
            bound=BoundOwnerProvider(config,provider,approved)
            org,event=metadata["org_id"],metadata["event_id"]
            def path(name,command,device=None,event_id=None):
                return f"/owner/v1/{name}/orgs/{org}/events/{event_id or event}/devices/{device or devices[name]}/{command}"
            def call(name,command,body=None,*,peer=None,key=None):
                route=path(name,command);raw=encode_canonical(body or {})
                c=bound.challenge(peers[name],proofs[name],route,raw)
                sig=(key or private[name]).sign(c.message,ec.ECDSA(hashes.SHA256()))
                return bound.invoke(peer or peers[name],proofs[name],route,raw,c.challenge_id,sig)
            win="windows";android="android"
            assert call(win,"enroll",key=private[android])[0]==403
            assert call(win,"enroll",peer=peers[android])[0]==403
            assert not provider.sessions.devices
            assert call(win,"enroll")== (200,{"state":"enrolled"})
            assert call(android,"enroll")== (200,{"state":"enrolled"})
            w=call(win,"session-open");a=call(android,"session-open");assert w[0]==a[0]==200
            ws,asess=w[1]["session"],a[1]["session"]
            assert call(win,"session-status",{"session":asess})[0]==403
            listing=call(win,"targets-list",{"session":ws});assert listing[0]==200
            server=next(x for x in listing[1]["targets"] if x["kind"]=="server")
            op=new_id();preview=call(win,"server-preview",{"session":ws,"operation_id":op,"target_id":server["target_id"],"action":"restart"})
            assert preview[0]==200,preview
            digest=preview[1]["digest"]
            assert call(win,"server-execute",{"session":ws,"operation_id":op,"digest":digest})[0]==403
            assert call(win,"server-approve",{"session":ws,"operation_id":op,"digest":digest})[0]==200
            assert call(win,"server-execute",{"session":ws,"operation_id":op,"digest":digest})[0]==200
            route=path(win,"session-status");raw=encode_canonical({"session":ws})
            c=bound.challenge(peers[win],proofs[win],route,raw);sig=private[win].sign(c.message,ec.ECDSA(hashes.SHA256()))
            assert bound.invoke(peers[win],proofs[win],route,raw,c.challenge_id,sig)[0]==200
            assert bound.invoke(peers[win],proofs[win],route,raw,c.challenge_id,sig)[0]==403
            try:bound.challenge(peers[win],proofs[win],path(win,"session-open",event_id=new_id()),b"{}")
            except IdentityError:pass
            else:raise AssertionError("Cross-event challenge accepted")
            # Separate local, exact-signed device administration commands: no remote HTTP route.
            from lfc_owner.identity.device_admin import DeviceAdministration
            newcomer=ec.generate_private_key(ec.SECP256R1());new_device=new_id();new_peer="fd12::12"
            candidates=root/"candidate.json";candidates.write_text(json.dumps({"schema_version":1,"devices":[{
                "client":win,"device_id":new_device,"ipv6":new_peer,"spki_b64":b64encode(newcomer.public_key().public_bytes(
                    serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).decode("ascii")}]}));candidates.chmod(0o600)
            admin=DeviceAdministration(bound,root,load_inventory(candidates,provider,metadata,candidates=True))
            def local(command,body,*,name=win,signature_key=None):
                secret=ws if name==win else asess
                raw=encode_canonical({"session":secret,**body})
                c=admin.challenge(peers[name],proofs[name],name,devices[name],command,raw)
                sig=(signature_key or private[name]).sign(c.message,ec.ECDSA(hashes.SHA256()))
                return admin.invoke(peers[name],proofs[name],name,devices[name],command,raw,c.challenge_id,sig)
            def denied(fn):
                try:fn()
                except (IdentityError,ValueError):pass
                else:raise AssertionError("Unauthorized administration")
            try:
                assert local("list",{})["candidates"][0]["device_id"]==new_device
                assert not bound.allows_peer(new_peer)
                denied(lambda:local("list",{},signature_key=private[android]))
                denied(lambda:local("preview",{"operation_id":new_id(),"target_id":new_id(),"action":"add"}))
                p=local("preview",{"operation_id":new_id(),"target_id":new_device,"action":"add"})
                request={"operation_id":p["operation_id"],"digest":p["digest"]}
                stale=local("preview",{"operation_id":new_id(),"target_id":new_device,"action":"add"})
                stale_request={"operation_id":stale["operation_id"],"digest":stale["digest"]}
                local("approve",stale_request)
                denied(lambda:local("execute",request))
                denied(lambda:local("approve",request,name=android))
                assert local("approve",request)["state"]=="approved"
                result=local("execute",request)
                assert result["state"]=="completed" and local("execute",request)==result
                assert local("execute",stale_request)["state"]=="failed"
                raw=encode_canonical({"session":ws});c=admin.challenge(peers[win],proofs[win],win,devices[win],"list",raw)
                sig=private[win].sign(c.message,ec.ECDSA(hashes.SHA256()))
                assert admin.invoke(peers[win],proofs[win],win,devices[win],"list",raw,c.challenge_id,sig)["generation"]==1
                denied(lambda:admin.invoke(peers[win],proofs[win],win,devices[win],"list",raw,c.challenge_id,sig))
                assert bound.allows_peer(new_peer)
                route=path(win,"enroll",device=new_device);raw=encode_canonical({})
                c=bound.challenge(new_peer,proofs[win],route,raw)
                assert bound.invoke(new_peer,proofs[win],route,raw,c.challenge_id,newcomer.sign(c.message,ec.ECDSA(hashes.SHA256())))[0]==200
                route=path(win,"session-open",device=new_device);c=bound.challenge(new_peer,proofs[win],route,raw)
                opened=bound.invoke(new_peer,proofs[win],route,raw,c.challenge_id,newcomer.sign(c.message,ec.ECDSA(hashes.SHA256())))
                assert opened[0]==200
                denied(lambda:local("preview",{"operation_id":new_id(),"target_id":devices[android],"action":"remove"}))
                p=local("preview",{"operation_id":new_id(),"target_id":new_device,"action":"remove"})
                request={"operation_id":p["operation_id"],"digest":p["digest"]}
                local("approve",request)
                assert local("execute",request)["state"]=="completed"
                assert not bound.allows_peer(new_peer) and all(s.device!=new_device for s in provider.sessions.sessions.values())
                denied(lambda:bound.challenge(new_peer,proofs[win],route,raw))
                denied(lambda:local("preview",{"operation_id":new_id(),"target_id":new_device,"action":"add"}))
                assert admin.db.execute("SELECT count(*) FROM audit WHERE state='completed'").fetchone()[0]==2
                assert not local("list",{})["reconciliation_required"]
                # Simulate interrupted fixture audit: no more mutations or reuse of old operator state.
                admin._transition(stale["operation_id"],"unknown")
                assert local("list",{})["reconciliation_required"]
                denied(lambda:local("preview",{"operation_id":new_id(),"target_id":new_device,"action":"add"}))
            finally:admin.close()
            denied(lambda:DeviceAdministration(bound,root,()))
            assert call(win,"revoke",{"session":ws})==(200,{"state":"revoked"})
            assert not bound.allows_peer(peers[win])
            try:bound.challenge(peers[win],proofs[win],path(win,"enroll"),b"{}")
            except IdentityError:pass
            else:raise AssertionError("Revoked key allowed new challenge")
            # Actual IPv6 loopback TLS: valid bearer + fake client peer header cannot stand in for approved ULA.
            with BoundOwnerServer(config,"::1",0,TlsServerPolicy(v6cert,v6key),bound) as srv:
                t=Thread(target=srv.serve_forever,daemon=True);t.start()
                try:
                    body=encode_canonical({"path":path(android,"session-status"),"body_b64":b64encode(encode_canonical({"session":asess})).decode()})
                    for spoof in (False,True):
                        h={"Authorization":"Bearer "+proofs[android],"Content-Type":"application/json"}
                        if spoof:h["X-Forwarded-For"]=peers[android]
                        conn=http.client.HTTPSConnection("::1",srv.server_port,context=ssl.create_default_context(cafile=str(v6cert)),timeout=4)
                        try:
                            conn.connect();assert conn.sock.version()=="TLSv1.3"
                            conn.request("POST","/owner-device/v1/challenge",body,h)
                            result=conn.getresponse();assert result.status==403;result.read()
                        finally:conn.close()
                finally:srv.shutdown();t.join(3)
        # Packaged CLI validates exact pin and protected explicit inventory, and exposes only ::1 denial-test socket.
        artifact=root/"artifact"
        run([sys.executable,str(ROOT/"scripts/build.py"),"--output-dir",str(artifact)],check=True,timeout=15)
        package=next(artifact.glob("*.pyz"))
        conf=root/"config.json";conf.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        args=[sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(conf),
              "--test-tls-cert",str(cert),"--test-tls-key",str(key),"--test-device-inventory",str(inventory),
              "--test-device-bind-ipv6","::1","--test-device-tls-cert",str(v6cert),"--test-device-tls-key",str(v6key),
              "owner-device-fixture"]
        with Popen(args,stdout=PIPE,stderr=PIPE,text=True,cwd=root) as proc:
            try:
                assert select.select([proc.stdout],[],[],12)[0]
                line=proc.stdout.readline()
                assert line,proc.stderr.read()
                info=json.loads(line)
                assert info["device_proof_required"] is True and info["host"]=="::1"
            finally:
                proc.terminate();proc.wait(timeout=15)
        print("Bound owner provider: registered keys + exact request/peer, owning session and synthetic worker preview/approve/execute, replay/revocation; actual IPv6 TLS loopback spoof denial and packaged CLI passed. Physical ULA devices still pending.")


if __name__=="__main__":main(Path(sys.argv[1]).resolve())
