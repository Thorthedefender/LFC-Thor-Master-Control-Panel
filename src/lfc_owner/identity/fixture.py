"""Disposable owner proof fixture. Never an external issuer or public enrollment."""
from contextlib import contextmanager,ExitStack
from pathlib import Path
import tempfile
from time import time
from threading import Thread
from lfc_foundation.security import TlsClientPolicy
from ..targets.inventory import TargetSpec,TargetInventory
from ..targets.fixture import TestTargetServer
from ..targets.process import ManagedProcess
from ..targets.actions import ServerActions
from ..targets.application import ManagedApplication
from ..targets.app_actions import ApplicationActions
from ..targets.database import RegisteredTestDatabase
from ..targets.db_actions import DatabaseActions

from lfc_foundation.identity import OwnerTrust,OwnerBinding,OwnerTestIssuer
from lfc_foundation.values import new_id
from .sessions import CLIENTS,OwnerSessions
from .provider import OwnerIdentityProvider
from .proof_files import LocalProofFiles

SCOPES="owner.status.read owner.device.enroll owner.device.revoke owner.device.admin owner.action.preview owner.target.read owner.server.preview owner.server.approve owner.server.execute owner.server.diagnostics owner.server.config-preview owner.app.status owner.app.preview owner.app.approve owner.app.execute owner.db.status owner.db.preview owner.db.approve owner.db.execute owner.summary.read owner.update.read owner.bench-check.read owner.bench-check.queue"


@contextmanager
def owner_fixture(config,policy,*,clock=time,summary=None,updates=None,proof_directory=None):
    issuer="https://owner.synthetic.invalid";subject,actor,org,event=(new_id() for _ in range(4))
    if summary is not None:org,event=summary.org,summary.event
    if updates is not None:
        if summary is not None and (org,event)!=(updates.org,updates.event):raise ValueError("Provider scope mismatch")
        org,event=updates.org,updates.event
    trusts={c:OwnerTrust(issuer,a,"urn:lfc:test:owner-mfa") for c,a in CLIENTS.items()}
    issuers={c:OwnerTestIssuer(config,p,clock=clock) for c,p in trusts.items()}
    class Directory:
        def resolve(self,iss,sub):
            return OwnerBinding(actor,True) if (iss,sub)==(issuer,subject) else None
    authority=OwnerSessions(config,trusts,issuers,Directory(),org,event,clock=clock)
    with tempfile.TemporaryDirectory(prefix="lfc-owner-proof-") as destination,ExitStack() as cleanup:
        root=Path(destination)
        proofs=LocalProofFiles(Path(proof_directory) if proof_directory is not None else root,issuers,subject,SCOPES,refresh=proof_directory is not None)
        cleanup.callback(proofs.close)
        file_paths=proofs.paths()
        targets=[];managed={};apps={};dbs={}
        for kind in ("server","application","database"):
            identifier=new_id()
            child=None
            if kind=="server":
                child=ManagedProcess(root/"managed-fixture");cleanup.callback(child.close);child.start();managed[identifier]=(org,event,child)
            if kind=="application":
                child=ManagedApplication(root/"application-fixture");cleanup.callback(child.close);apps[identifier]=(org,event,child)
            if kind=="database":
                child=RegisteredTestDatabase(root/"database-fixture",clock=clock);dbs[identifier]=(org,event,child)
            server=cleanup.enter_context(TestTargetServer(kind,root,policy,child));thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def stop(s=server,t=thread):s.shutdown();t.join(3)
            cleanup.callback(stop)
            targets.append(TargetSpec(identifier,kind,"Synthetic "+kind,"lfc-test-"+kind,"0.1.0-test",org,event,
                f"https://127.0.0.1:{server.server_port}",TlsClientPolicy(ca_file=policy.cert_file),("0.2.0-test",) if kind in ("application","database") else ()))
        actions=ServerActions(config,root,managed,clock=clock);cleanup.callback(actions.close)
        app_actions=ApplicationActions(config,root,apps,clock=clock);cleanup.callback(app_actions.close)
        db_actions=DatabaseActions(config,root,dbs,clock=clock);cleanup.callback(db_actions.close)
        yield OwnerIdentityProvider(authority,TargetInventory(config,tuple(targets),clock=clock),actions,app_actions,db_actions,summary,updates),{"org_id":org,"event_id":event,"proof_files":file_paths,"mode":"test-only","local_proof_refresh":proof_directory is not None}
