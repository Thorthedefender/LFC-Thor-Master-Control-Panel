"""Disposable owner proof fixture. Never an external issuer or public enrollment."""
from contextlib import contextmanager,ExitStack
from pathlib import Path
import os
import tempfile
from time import time
from threading import Thread
from lfc_foundation.security import TlsClientPolicy
from ..targets.inventory import TargetSpec,TargetInventory
from ..targets.fixture import TestTargetServer

from lfc_foundation.identity import OwnerTrust,OwnerBinding,OwnerTestIssuer
from lfc_foundation.values import new_id
from .sessions import CLIENTS,OwnerSessions
from .provider import OwnerIdentityProvider

SCOPES="owner.status.read owner.device.enroll owner.device.revoke owner.action.preview owner.target.read"


@contextmanager
def owner_fixture(config,policy,*,clock=time):
    issuer="https://owner.synthetic.invalid";subject,actor,org,event=(new_id() for _ in range(4))
    trusts={c:OwnerTrust(issuer,a,"urn:lfc:test:owner-mfa") for c,a in CLIENTS.items()}
    issuers={c:OwnerTestIssuer(config,p,clock=clock) for c,p in trusts.items()}
    class Directory:
        def resolve(self,iss,sub):
            return OwnerBinding(actor,True) if (iss,sub)==(issuer,subject) else None
    authority=OwnerSessions(config,trusts,issuers,Directory(),org,event,clock=clock)
    with tempfile.TemporaryDirectory(prefix="lfc-owner-proof-") as destination,ExitStack() as cleanup:
        root=Path(destination)
        file_paths={}
        for c,iss in issuers.items():
            path=root/(c+"-test-proof.txt")
            descriptor=os.open(path,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o600)
            with os.fdopen(descriptor,"w") as stream:stream.write(iss.issue(subject,SCOPES))
            file_paths[c]=str(path)
        targets=[]
        for kind in ("server","application","database"):
            server=cleanup.enter_context(TestTargetServer(kind,root,policy));thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def stop(s=server,t=thread):s.shutdown();t.join(3)
            cleanup.callback(stop)
            targets.append(TargetSpec(new_id(),kind,"Synthetic "+kind,"lfc-test-"+kind,"0.1.0-test",org,event,
                f"https://127.0.0.1:{server.server_port}",TlsClientPolicy(ca_file=policy.cert_file)))
        yield OwnerIdentityProvider(authority,TargetInventory(config,tuple(targets),clock=clock)),{"org_id":org,"event_id":event,"proof_files":file_paths,"mode":"test-only"}
