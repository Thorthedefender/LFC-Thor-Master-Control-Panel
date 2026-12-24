"""Explicit local TEST provisioning and standalone registered status listener."""
from contextlib import nullcontext
from base64 import b32encode,b64decode,b64encode
from getpass import getpass
from hashlib import sha256
from importlib.resources import files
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
from lfc_foundation.values import decode_canonical,encode_canonical,new_id,parse_id
from lfc_foundation.ecosystem.engine import write_new,sync_dir
from .sessions import CLIENTS
from .registered_login import initialize,RegisteredOwnerLogin,ULA,read_private,need,read_registered_profile,private_root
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


def _approved_certificate(cert_path,bind,expected):
    cert_path=Path(cert_path).absolute()
    need(IPv6Address(bind) in ULA and str(IPv6Address(bind))==bind)
    try:
        raw=read_artifact(cert_path.parent,cert_path.name,16384)
        need(re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?",raw) is not None)
        cert=x509.load_pem_x509_certificate(raw)
        san=cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
        need(list(san)==[x509.IPAddress(IPv6Address(bind))] and
             cert.extensions.get_extension_for_class(x509.BasicConstraints).value.ca and
             cert.subject==cert.issuer and cert.not_valid_before_utc<=datetime.now(timezone.utc)<cert.not_valid_after_utc and
             sha256(cert.public_bytes(Encoding.DER)).hexdigest()==expected)
        cert.verify_directly_issued_by(cert)
    except Exception:raise ValueError("Registered TEST TLS certificate denied.") from None
    return cert.public_bytes(Encoding.DER)


def export(args,config):
    """Public trust records only; never read private seed, password or DB."""
    need(config.profile=="test" and 0<args.port<=65535)
    bind=args.test_device_bind_ipv6;der=_approved_certificate(args.test_device_tls_cert,bind,args.registered_tls_cert_sha256)
    root,value,devices=read_registered_profile(args.registered_profile_root,args.registered_profile_sha256)
    contract=json.loads(files("lfc_owner.identity").joinpath("owner-registered-profile-v1.json").read_text())
    need(contract=={"schema_version":1,"profile":"registered-owner-test-device",
        "public_fields":["schema_version","profile","client","origin","org","event","device","approved_ipv6","ca_b64","ca_sha256","spki_sha256","registered_profile_sha256"],
        "clients":["windows","android"],"private_key_exported":False,"bearer_exported":False,
        "independent_pins_required":["ca_sha256","registered_profile_sha256"],"changed_identity_requires_local_review":True,"production_authorized":False})
    output=Path(args.registered_public_output).absolute()
    need(output!=root and root not in output.parents and output not in root.parents)
    output=private_root(output,new=True)
    for row in devices:
        client=next(name for name,audience in CLIENTS.items() if audience==row.audience)
        record={"schema_version":1,"profile":"registered-owner-test-device","client":client,
                "origin":f"https://[{bind}]:{args.port}","org":value["org"],"event":value["event"],
                "device":row.device_id,"approved_ipv6":row.ipv6,"ca_b64":b64encode(der).decode("ascii"),
                "ca_sha256":args.registered_tls_cert_sha256,"spki_sha256":row.fingerprint,
                "registered_profile_sha256":args.registered_profile_sha256}
        need(set(record)==set(contract["public_fields"]))
        write_new(output/f"owner-{client}-{row.device_id}.json",encode_canonical(record))
    sync_dir(output);sync_dir(output.parent)
    print(json.dumps({"profile":"test","status":"public-registered-profiles-exported","records":len(devices),
                      "registered_profile_sha256":args.registered_profile_sha256,
                      "certificate_sha256":args.registered_tls_cert_sha256,"production_authorized":False},sort_keys=True))
    return 0


def serve(args,config):
    need(config.profile=="test" and args.port>0 and IPv6Address(args.test_device_bind_ipv6) in ULA)
    cert_path=args.test_device_tls_cert.absolute();key_path=args.test_device_tls_key.absolute()
    _approved_certificate(cert_path,args.test_device_bind_ipv6,args.registered_tls_cert_sha256)
    policy=TlsServerPolicy(cert_path,key_path)
    login=RegisteredOwnerLogin.reopen(config,args.registered_profile_root,args.registered_profile_sha256)
    try:
        updates=load_fixture_config(args.test_update_status_config)
        need((updates.org,updates.event)==(login.org,login.event))
        diagnostics=None
        if args.registered_diagnostics_config is not None:
            from .registered_diagnostics import RegisteredDiagnostics
            diagnostics=RegisteredDiagnostics(config,login,args.registered_diagnostics_config,
                args.registered_diagnostics_config_sha256,args.test_update_status_config)
            if args.registered_status_config_sha256 is not None:
                need(args.registered_status_config_sha256==diagnostics.data["status_config_sha256"])
            login.configure_diagnostics(diagnostics)
        reports=None
        if args.registered_reports_config is not None:
            from .registered_reports import RegisteredReports
            reports=RegisteredReports(config,login,args.registered_reports_config,args.registered_reports_config_sha256,
                                      args.test_update_status_config,args.registered_reports_relay_config)
            if args.registered_status_config_sha256 is not None:
                need(args.registered_status_config_sha256==reports.data["status_config_sha256"])
            login.configure_reports(reports)
        inventory=None
        if getattr(args,"registered_store_inventory_config",None) is not None:
            from .registered_store_inventory import RegisteredStoreInventory,disjoint
            inventory=RegisteredStoreInventory(config,login,args.registered_store_inventory_config,
                args.registered_store_inventory_config_sha256,args.test_update_status_config,
                args.registered_store_inventory_report_config,args.registered_store_inventory_relay_config)
            if args.registered_status_config_sha256 is not None:
                need(args.registered_status_config_sha256==inventory.data["status_config_sha256"])
            if diagnostics is not None:
                need(diagnostics.data["status_config_sha256"]==inventory.data["status_config_sha256"]
                     and diagnostics.data["host_binding_sha256"]==inventory.data["host_binding_sha256"]
                     and all(disjoint(a,b) for a in (diagnostics.path.parent,diagnostics.root) for b in
                         (inventory.path.parent,inventory.store[0].parent,inventory.report_config[0].parent)))
            if reports is not None:
                need(inventory.report_config==reports.report_config and inventory.status==reports.status
                     and all(inventory.data[k]==reports.data[k] for k in ("bench_profile_sha256","host_binding_sha256"))
                     and disjoint(inventory.path.parent,reports.path.parent)
                     and disjoint(inventory.store[0].parent,reports.path.parent))
            login.configure_store_inventory(inventory)
        wake=nullcontext(None)
        if args.registered_wake_config is not None:
            from .registered_wake import open_wake,config_snapshot,approved_ca
            if reports is not None:
                separate=config_snapshot(args.registered_wake_config,args.registered_wake_config_sha256,"wake_proof")
                from .registered_reports import disjoint
                need(disjoint(separate[0].parent,reports.report_config[0].parent)
                     and separate[4]!=reports.report_config[4] and separate[8]!=reports.report_config[8]
                     and approved_ca(separate[6],args.registered_wake_ca_sha256)!=approved_ca(reports.report_config[6],reports.data["report_ca_sha256"]))
            if inventory is not None:
                from .registered_store_inventory import disjoint
                separate=config_snapshot(args.registered_wake_config,args.registered_wake_config_sha256,"wake_proof")
                wake_key=approved_ca(separate[6],args.registered_wake_ca_sha256)
                ledger=args.registered_wake_ledger.absolute()
                need(all(disjoint(ledger,p) and disjoint(separate[0].parent,p) for p in
                         (inventory.path.parent,inventory.store[0].parent,inventory.report_config[0].parent)))
                for prior in (inventory.store,inventory.report_config):
                    need(separate[4]!=prior[4] and separate[8]!=prior[8] and wake_key!=approved_ca(prior[6]))
            wake=open_wake(config,login,args.test_update_status_config,args.registered_status_config_sha256,
                           args.registered_wake_config,args.registered_wake_config_sha256,args.registered_wake_ca_sha256,
                           args.registered_wake_ledger)
        with wake as actions:
            provider=OwnerIdentityProvider(login.sessions,updates=updates)
            bound=BoundOwnerProvider(config,provider,tuple(login.devices.values()))
            if actions is not None:bound.configure_bench_check(actions)
            if diagnostics is not None:bound.configure_registered_diagnostics(diagnostics)
            if reports is not None:bound.configure_registered_reports(reports)
            if inventory is not None:bound.configure_registered_store_inventory(inventory)
            with BoundOwnerServer(config,args.test_device_bind_ipv6,args.port,policy,bound,login=login) as server:
                print(json.dumps({"service":"LFC-Thor-Master-Control-Panel","host":server.bind,"port":server.server_port,
                    "profile":"test","mode":"registered-status-with-test-check" if actions is not None else "registered-status-with-diagnostics" if diagnostics is not None else "registered-status-only","registered_profile_sha256":login.profile_sha,
                    "certificate_sha256":args.registered_tls_cert_sha256,"org_id":login.org,"event_id":login.event,
                    "transport":"https","registered_host_diagnostics":diagnostics is not None,"registered_reports":reports is not None,"registered_store_inventory":inventory is not None,"production_authorized":False},sort_keys=True),flush=True)
                def stop(_signum,_frame):raise KeyboardInterrupt
                signal.signal(signal.SIGTERM,stop)
                try:server.serve_forever(poll_interval=.1)
                except KeyboardInterrupt:pass
        return 0
    finally:login.close()
