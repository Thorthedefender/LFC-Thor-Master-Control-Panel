"""Pinned test-only host status reader with distinct service credential."""
from pathlib import Path
from time import time
import json,os,re,stat
from lfc_foundation.communication import ApiClient,HttpTransport,RetryPolicy
from lfc_foundation.security import TlsClientPolicy,FileSecrets,SecretRef,SecretValue
from lfc_foundation.values import parse_id
from ..identity.sessions import OwnerDenied
from .validation import contract,validate_envelope


class UpdateStatusGateway:
    def __init__(self,org,event,origin,tls,supplier,*,clock=time):
        if (type(origin) is not str or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",origin)
                or not 1<=int(origin.rsplit(":",1)[1])<=65535 or type(tls) is not TlsClientPolicy
                or not callable(supplier)):
            raise ValueError("Explicit fixed update status test provider required")
        self.org,self.event=parse_id(org),parse_id(event)
        self.schema=contract()
        self.client=ApiClient(HttpTransport(origin,tls_policy=tls),retry=RetryPolicy(attempts=1))
        self.supplier,self.clock=supplier,clock

    def report(self,session):
        if (session.org,session.event)!=(self.org,self.event):
            raise OwnerDenied("Update status scope denied")
        token=self.supplier()
        if type(token) is not SecretValue:
            raise RuntimeError("Separate host status credential unavailable")
        route=self.schema["route"].format(org_id=self.org,event_id=self.event)
        try:
            envelope=self.client.request("GET",route,authorization="Bearer "+token.reveal_text(),timeout=2).value
            return validate_envelope(envelope,self.org,self.event,self.clock(),self.schema)
        except Exception as exc:
            raise RuntimeError("Update status unavailable") from exc


def load_fixture_config(path):
    path=Path(path).absolute();info=path.lstat()
    if not stat.S_ISREG(info.st_mode) or info.st_uid!=os.geteuid() or info.st_mode&0o077 or not 0<info.st_size<=8192:
        raise ValueError("Protected update status configuration required")
    raw=json.loads(path.read_text())
    if type(raw) is not dict or set(raw)!={"org_id","event_id","ca_file","origin","read_proof"}:
        raise ValueError("Exact update status configuration fields required")
    names=(raw["ca_file"],raw["read_proof"])
    if any(type(n) is not str or not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}",n) for n in names) or len(set(names))!=2:
        raise ValueError("Fixed distinct local filenames required")
    secret=FileSecrets(path.parent,(names[1],));tls=TlsClientPolicy(ca_file=path.parent/names[0])
    return UpdateStatusGateway(raw["org_id"],raw["event_id"],raw["origin"],tls,
                               lambda:secret.resolve(SecretRef("file",names[1])))
