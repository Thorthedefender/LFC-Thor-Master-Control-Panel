"""Load an explicitly operator-approved local synthetic owner device inventory."""
from base64 import b64decode,b64encode
from pathlib import Path
import os
import stat

from lfc_foundation.communication.json_body import decode_body
from lfc_foundation.identity.owner_device import OwnerDevice
from .sessions import CLIENTS


def load_inventory(path,provider,metadata,*,candidates=False):
    path=Path(path).absolute()
    parent=path.parent.lstat()
    if not stat.S_ISDIR(parent.st_mode) or parent.st_uid!=os.geteuid() or parent.st_mode&0o022:
        raise ValueError("Protected owner device configuration directory required.")
    fd=os.open(path,os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,"rb") as f:
        before=os.fstat(f.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid!=os.geteuid() or before.st_mode&0o077
                or not 0<before.st_size<=16384):
            raise ValueError("Private local approved inventory required.")
        raw=f.read(16385);after=os.fstat(f.fileno())
        if len(raw)!=before.st_size or (before.st_mtime_ns,before.st_ctime_ns)!=(after.st_mtime_ns,after.st_ctime_ns):
            raise ValueError("Owner inventory changed while reading.")
    data=decode_body(raw)
    if type(data) is not dict or set(data)!={"schema_version","devices"} or type(data["schema_version"]) is not int or data["schema_version"]!=1:
        raise ValueError("Invalid local owner inventory schema.")
    if type(data["devices"]) is not list or not (1 if candidates else 2)<=len(data["devices"])<=32:
        raise ValueError("Approved synthetic device inventory required.")
    devices=[]
    for row in data["devices"]:
        if type(row) is not dict or set(row)!={"client","device_id","ipv6","spki_b64"}:
            raise ValueError("Invalid local owner device.")
        client=row["client"];key=row["spki_b64"]
        if type(client) is not str or client not in CLIENTS or type(key) is not str or not key.isascii() or len(key)>344:
            raise ValueError("Invalid owner key record.")
        der=b64decode(key,validate=True)
        if b64encode(der).decode("ascii")!=key:
            raise ValueError("Invalid SPKI encoding.")
        # Fixture-generated local proof identifies the single configured synthetic owner,
        # never a caller-supplied actor or role.
        proof=Path(metadata["proof_files"][client]).read_text()
        principal=provider.sessions.validators[client].authenticate(proof)
        devices.append(OwnerDevice(row["device_id"],principal.actor_id,CLIENTS[client],row["ipv6"],der))
    return tuple(devices)
