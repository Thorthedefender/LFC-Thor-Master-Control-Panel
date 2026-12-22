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
from ..targets.process import ManagedProcess
from ..targets.actions import ServerActions

from lfc_foundation.identity import OwnerTrust,OwnerBinding,OwnerTestIssuer
from lfc_foundation.values import new_id
from .sessions import CLIENTS,OwnerSessions
from .provider import OwnerIdentityProvider

SCOPES="owner.status.read owner.device.enroll owner.device.revoke owner.action.preview owner.target.read owner.server.preview owner.server.approve owner.server.execute owner.server.diagnostics owner.server.config-preview"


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
        targets=[];managed={}
        for kind in ("server","application","database"):
            identifier=new_id()
            child=None
            if kind=="server":
                child=ManagedProcess(root/"managed-fixture");cleanup.callback(child.close);child.start();managed[identifier]=(org,event,child)
            server=cleanup.enter_context(TestTargetServer(kind,root,policy,child));thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def stop(s=server,t=thread):s.shutdown();t.join(3)
            cleanup.callback(stop)
            targets.append(TargetSpec(identifier,kind,"Synthetic "+kind,"lfc-test-"+kind,"0.1.0-test",org,event,
                f"https://127.0.0.1:{server.server_port}",TlsClientPolicy(ca_file=policy.cert_file)))
        actions=ServerActions(config,root,managed,clock=clock);cleanup.callback(actions.close)
        yield OwnerIdentityProvider(authority,TargetInventory(config,tuple(targets),clock=clock),actions),{"org_id":org,"event_id":event,"proof_files":file_paths,"mode":"test-only"}
