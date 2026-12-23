"""Explicit local TEST provisioning and standalone registered status listener."""
from base64 import b32encode,b64decode,b64encode
from getpass import getpass
from hashlib import sha256
from ipaddress import IPv6Address
from pathlib import Path
from secrets import token_bytes
import json,os,re,signal,stat,sys
from datetime import datetime,timezone

from cryptography import x509
from cryptography.hazmat.primitives.serialization import Encoding
from lfc_foundation.identity.owner_device import OwnerDevice
from lfc_foundation.release.artifacts import read_artifact
from lfc_foundation.security import SecretValue,TlsServerPolicy
from lfc_foundation.values import decode_canonical,new_id,parse_id
from .sessions import CLIENTS
from .registered_login import initialize,RegisteredOwnerLogin,ULA,read_private,need
from .provider import OwnerIdentityProvider
from .bound_provider import BoundOwnerProvider
from ..device_http import BoundOwnerServer
from ..updates.gateway import load_fixture_config


def _inventory(path,actor):
    path=Path(path).absolute();info=path.parent.lstat()
    need(path.resolve(strict=True)==path and stat.S_ISDIR(info.st_mode) and info.st_uid==os.geteuid() and not info.st_mode&0o022)
    raw=decode_canonical(read_private(path,16384))
    need(type(raw) is dict and set(raw)=={"schema_version","devices"} and type(raw["schema_version"]) is int
         and raw["schema_version"]==1 and type(raw["devices"]) is list and 2<=len(raw["devices"])<=32)
    rows=[]
    for entry in raw["devices"]:
        need(type(entry) is dict and set(entry)=={"client","device_id","ipv6","spki_b64"} and
             type(entry["client"]) is str and entry["client"] in CLIENTS and type(entry["spki_b64"]) is str
             and len(entry["spki_b64"])<=344)
        der=b64decode(entry["spki_b64"],validate=True);need(b64encode(der).decode("ascii")==entry["spki_b64"])
        rows.append(OwnerDevice(entry["device_id"],actor,CLIENTS[entry["client"]],entry["ipv6"],der))
    return tuple(rows)


def provision(args,config):
    need(config.profile=="test" and args.confirm_new_registered_test and sys.stdin.isatty() and sys.stdout.isatty())
    org,event=parse_id(args.registered_org),parse_id(args.registered_event)
    actor,subject=new_id(),new_id()
    devices=_inventory(args.registered_inventory,actor)
    password=getpass("New synthetic OWNER test password: ")
    need(password==getpass("Repeat synthetic OWNER test password: "))
    seed=token_bytes(32)
    pin=initialize(args.registered_profile_root,actor,subject,org,event,devices,SecretValue(password.encode("utf-8")),
                   SecretValue(seed),confirm_test_only=True)
    # Seed is shown once in the explicit local operator TTY. It is never an
    # HTTP response, app profile, repo artifact or ordinary service proof.
    print("Synthetic Owner TEST authenticator seed (local only, TOTP SHA1/6 digits/30s): "+b32encode(seed).decode("ascii").rstrip("="),flush=True)
    print(json.dumps({"profile":"test","registered_profile_sha256":pin,"org_id":org,"event_id":event,
                      "production_authorized":False},sort_keys=True),flush=True)
    return 0


def serve(args,config):
    need(config.profile=="test" and args.port>0 and IPv6Address(args.test_device_bind_ipv6) in ULA)
    cert_path=args.test_device_tls_cert.absolute();key_path=args.test_device_tls_key.absolute()
    try:
        raw=read_artifact(cert_path.parent,cert_path.name,16384)
        need(re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?",raw) is not None)
        cert=x509.load_pem_x509_certificate(raw)
        san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        need(list(san)==[x509.IPAddress(IPv6Address(args.test_device_bind_ipv6))] and
             cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
             cert.subject==cert.issuer and cert.not_valid_before_utc<=datetime.now(timezone.utc)<cert.not_valid_after_utc and
             sha256(cert.public_bytes(Encoding.DER)).hexdigest()==args.registered_tls_cert_sha256)
        cert.verify_directly_issued_by(cert)
    except Exception:raise ValueError("Registered TEST TLS certificate denied.") from None
    policy=TlsServerPolicy(cert_path,key_path)
    login=RegisteredOwnerLogin.reopen(config,args.registered_profile_root,args.registered_profile_sha256)
    try:
        updates=load_fixture_config(args.test_update_status_config)
        need((updates.org,updates.event)==(login.org,login.event))
        provider=OwnerIdentityProvider(login.sessions,updates=updates)
        bound=BoundOwnerProvider(config,provider,tuple(login.devices.values()))
        with BoundOwnerServer(config,args.test_device_bind_ipv6,args.port,policy,bound,login=login) as server:
            print(json.dumps({"service":"LFC-Thor-Master-Control-Panel","host":server.bind,"port":server.server_port,
                "profile":"test","mode":"registered-status-only","registered_profile_sha256":login.profile_sha,
                "certificate_sha256":args.registered_tls_cert_sha256,"org_id":login.org,"event_id":login.event,
                "transport":"https","production_authorized":False},sort_keys=True),flush=True)
            def stop(_signum,_frame):raise KeyboardInterrupt
            signal.signal(signal.SIGTERM,stop)
            try:server.serve_forever(poll_interval=.1)
            except KeyboardInterrupt:pass
        return 0
    finally:login.close()
