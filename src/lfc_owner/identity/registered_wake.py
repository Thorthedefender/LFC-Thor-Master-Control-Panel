"""Locally reviewed registered TEST wake lane, independent of status authority."""
from contextlib import contextmanager
from hashlib import sha256
from pathlib import Path
from datetime import datetime, timezone
from ipaddress import IPv4Address
import fcntl, json, os, re, sqlite3
from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue, TlsClientPolicy
from lfc_foundation.values import parse_id, encode_canonical
from lfc_foundation.ecosystem.engine import write_new, sync_dir
from .registered_login import need, private_root, private_file, read_private
from ..consume_pin import _unique
from ..updates.wake_gateway import BenchCheckGateway
from ..level0.wake_actions import BenchCheckActions

from .bound_bench_check import SCOPES as COMMAND_SCOPES

SCOPES = tuple(COMMAND_SCOPES.values())
NAME = re.compile(r"[A-Za-z0-9][A-Za-z0-9_.-]{0,63}")
TOKEN = re.compile(rb"[A-Za-z0-9_-]{32,128}")


def config_snapshot(path, digest, proof_field):
    path = Path(path).absolute()
    private_root(path.parent)
    raw = read_private(path, 8192)
    need(type(digest) is str and sha256(raw).hexdigest() == digest)
    data = json.loads(raw, object_pairs_hook=_unique)
    need(type(data) is dict and set(data) == {"org_id", "event_id", "ca_file", "origin", proof_field})
    org, event = parse_id(data["org_id"]), parse_id(data["event_id"])
    origin = data["origin"]
    need(type(origin) is str and re.fullmatch(r"https://127\.0\.0\.1:[1-9][0-9]{0,4}", origin)
         and int(origin.rsplit(":", 1)[1]) <= 65535)
    names = (data["ca_file"], data[proof_field])
    need(all(type(n) is str and NAME.fullmatch(n) for n in names) and len(set(names)) == 2)
    ca, proof = (path.parent / n for n in names)
    cert = read_artifact(ca.parent, ca.name, 16384)
    secret = read_private(proof, 128)
    need(TOKEN.fullmatch(secret) and len({path, ca, proof}) == 3)
    return path, raw, org, event, origin, ca, cert, proof, secret


def approved_ca(raw, digest=None):
    try:
        need(re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?", raw))
        cert = x509.load_pem_x509_certificate(raw)
        der = cert.public_bytes(Encoding.DER)
        need((digest is None or sha256(der).hexdigest() == digest)
             and cert.subject == cert.issuer
             and cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca
             and list(cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) == [x509.IPAddress(IPv4Address("127.0.0.1"))]
             and cert.not_valid_before_utc <= datetime.now(timezone.utc) < cert.not_valid_after_utc)
        cert.verify_directly_issued_by(cert)
        return cert.public_key().public_bytes(Encoding.DER, PublicFormat.SubjectPublicKeyInfo)
    except Exception:
        raise ValueError("Independent registered TEST relay certificate denied.") from None


@contextmanager
def open_wake(config, login, status_path, status_sha, wake_path, wake_sha, ca_sha, ledger_root):
    """Only explicit local startup, not a route or a persisted bearer privilege."""
    need(config.profile == "test" and type(ca_sha) is str and re.fullmatch(r"[a-f0-9]{64}", ca_sha))
    status = config_snapshot(status_path, status_sha, "read_proof")
    wake = config_snapshot(wake_path, wake_sha, "wake_proof")
    need(status[2:4] == wake[2:4] == (login.org, login.event)
         and status[4] != wake[4] and status[6] != wake[6] and status[8] != wake[8]
         and len({status[0], status[5], status[7], wake[0], wake[5], wake[7]}) == 6
         and approved_ca(status[6]) != approved_ca(wake[6], ca_sha))
    root = private_root(ledger_root)
    need(all(root != p and root not in p.parents and p not in root.parents
             for p in (login.root, status[0].parent, wake[0].parent)))
    lock_path = root / "registered-wake.lock"
    db = root / "owner-bench-check.sqlite3"
    binding = root / "registered-wake.binding.json"
    record = encode_canonical({"schema_version":1,"profile":"test","owner_profile_sha256":login.profile_sha,
                               "org_id":login.org,"event_id":login.event,"status_config_sha256":status_sha,
                               "wake_config_sha256":wake_sha,"wake_ca_sha256":ca_sha})
    allowed = {lock_path.name, binding.name, db.name, db.name + "-wal", db.name + "-shm"}
    need(set(os.listdir(root)) <= allowed)
    if not lock_path.exists():
        write_new(lock_path, b"registered-wake-test-v1\n")
    st = private_file(lock_path)
    fd = os.open(lock_path, os.O_RDWR | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        locked = os.fstat(fd)
        need((st.st_dev,st.st_ino)==(locked.st_dev,locked.st_ino))
        new = not binding.exists()
        if new:
            need(set(os.listdir(root)) == {lock_path.name})
            write_new(binding, record)
            write_new(db, b"")
            sync_dir(root)
        need(read_private(binding, 8192)==record)
        db_stat=private_file(db)
        if not new:need(db_stat.st_size>0)
        for path in (db, root / (db.name+"-wal"), root / (db.name+"-shm")):
            if path.exists() or path.is_symlink():
                private_file(path)

        if not new:
            # Refuse a lost/replaced/empty or structurally different audit
            # database. OperationLedger must not silently recreate history.
            check=sqlite3.connect(db.as_uri()+"?mode=ro",uri=True,timeout=2)
            try:
                check.execute("PRAGMA trusted_schema=OFF")
                need(check.execute("PRAGMA integrity_check").fetchone()==("ok",))
                need(check.execute("SELECT name,type FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' ORDER BY name").fetchall()
                     ==[("audit","table"),("operations","table")])
                for table,names in (("audit",("seq","op_id","state","stamped")),
                    ("operations",("id","actor","client","device","org","event","target","action","digest","expires",
                                   "before_state","state","after_state","updated"))):
                    need(tuple(row[1] for row in check.execute("PRAGMA table_info("+table+")"))==names)
            finally:check.close()

        def recheck():
            need(config_snapshot(status_path, status_sha, "read_proof") == status
                 and config_snapshot(wake_path, wake_sha, "wake_proof") == wake
                 and approved_ca(wake[6], ca_sha) != approved_ca(status[6]))
            need(read_private(binding,8192)==record)
            current=private_file(lock_path)
            need((locked.st_dev,locked.st_ino)==(current.st_dev,current.st_ino))
            current_db=private_file(db)
            need((db_stat.st_dev,db_stat.st_ino)==(current_db.st_dev,current_db.st_ino))

        def supply():
            recheck()
            return SecretValue(wake[8])

        gateway = BenchCheckGateway(wake[2], wake[3], wake[4], TlsClientPolicy(ca_file=wake[5]), supply, clock=login.clock)
        actions = BenchCheckActions(config, root, gateway, clock=login.clock)
        try:
            sync_dir(root)
            recheck()
            login.configure_wake(actions, recheck)
            yield actions
        finally:
            login.close()
            actions.close()
    except sqlite3.DatabaseError:
        raise ValueError("Registered TEST wake ledger unavailable.") from None
    finally:
        os.close(fd)
