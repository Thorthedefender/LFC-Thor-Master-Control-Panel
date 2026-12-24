"""Local owner control-plane diagnostic CLI. No managed action routes."""
from argparse import ArgumentParser
import json
from pathlib import Path
import signal
import sys
from contextlib import nullcontext

from . import SERVICE
from .bootstrap import verified_foundation


def main():
    parser = ArgumentParser(description=__doc__)
    parser.add_argument("--foundation-candidate", type=Path, required=True)
    parser.add_argument("--config", type=Path)
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--test-tls-cert", type=Path)
    parser.add_argument("--test-tls-key", type=Path)
    parser.add_argument("--test-summary-config",type=Path)
    parser.add_argument("--test-update-status-config",type=Path)
    parser.add_argument("--test-proof-directory",type=Path,help="Explicit private empty local directory for synthetic owner proof renewal.")
    parser.add_argument("--test-device-inventory",type=Path)
    parser.add_argument("--test-device-bind-ipv6")
    parser.add_argument("--test-device-tls-cert",type=Path)
    parser.add_argument("--test-device-tls-key",type=Path)
    parser.add_argument("--registered-profile-root",type=Path)
    parser.add_argument("--registered-profile-sha256")
    parser.add_argument("--registered-tls-cert-sha256")
    parser.add_argument("--registered-inventory",type=Path)
    parser.add_argument("--registered-org")
    parser.add_argument("--registered-event")
    parser.add_argument("--confirm-new-registered-test",action="store_true")
    parser.add_argument("--registered-public-output",type=Path)
    parser.add_argument("--registered-status-config-sha256")
    parser.add_argument("--registered-wake-config",type=Path)
    parser.add_argument("--registered-wake-config-sha256")
    parser.add_argument("--registered-wake-ca-sha256")
    parser.add_argument("--registered-wake-ledger",type=Path)
    parser.add_argument("--registered-diagnostics-config",type=Path)
    parser.add_argument("--registered-diagnostics-config-sha256")
    parser.add_argument("--registered-reports-config",type=Path)
    parser.add_argument("--registered-reports-config-sha256")
    parser.add_argument("--registered-reports-relay-config",type=Path)
    parser.add_argument("--registered-store-inventory-config",type=Path)
    parser.add_argument("--registered-store-inventory-config-sha256")
    parser.add_argument("--registered-store-inventory-report-config",type=Path)
    parser.add_argument("--registered-store-inventory-relay-config",type=Path)
    parser.add_argument("command", choices=("doctor", "serve", "owner-fixture", "owner-device-fixture","owner-registered-provision","owner-registered-status","owner-registered-export"))
    args = parser.parse_args()
    device_options=(args.test_device_inventory,args.test_device_bind_ipv6,args.test_device_tls_cert,args.test_device_tls_key)
    device_mode=args.command=="owner-device-fixture"
    registered_mode=args.command=="owner-registered-status"
    provision_mode=args.command=="owner-registered-provision"
    export_mode=args.command=="owner-registered-export"
    registered_options=(args.registered_profile_root,args.registered_profile_sha256,args.registered_tls_cert_sha256,
                        args.registered_inventory,args.registered_org,args.registered_event,args.confirm_new_registered_test)
    wake_options=(args.registered_status_config_sha256,args.registered_wake_config,args.registered_wake_config_sha256,
                  args.registered_wake_ca_sha256,args.registered_wake_ledger)
    diagnostics_options=(args.registered_diagnostics_config,args.registered_diagnostics_config_sha256)
    reports_options=(args.registered_reports_config,args.registered_reports_config_sha256,args.registered_reports_relay_config)
    store_options=(args.registered_store_inventory_config,args.registered_store_inventory_config_sha256,
                   args.registered_store_inventory_report_config,args.registered_store_inventory_relay_config)
    if any(store_options) and (not registered_mode or not all(store_options)):
        parser.error("Registered store inventory requires all independent local review options.")
    if any(reports_options) and (not registered_mode or not all(reports_options)):
        parser.error("Registered reports require all independent local review options.")
    if any(diagnostics_options) and (not registered_mode or not all(diagnostics_options)):
        parser.error("Registered diagnostics require both independent local review options.")
    if any(wake_options) and (not registered_mode or not all(wake_options)):
        parser.error("Registered wake requires all five independent local review options.")
    if export_mode:
        if (not all(registered_options[:3]) or any(registered_options[3:]) or args.registered_public_output is None or
            args.test_device_inventory is not None or not args.test_device_bind_ipv6 or args.test_device_tls_cert is None or
            args.test_device_tls_key is not None or args.port<=0 or any((args.test_tls_cert,args.test_tls_key,
               args.test_update_status_config,args.test_summary_config,args.test_proof_directory))):
            parser.error("Explicit approved public registered TEST profile, TLS pin, ULA, port and new output required.")
    elif registered_mode:
        if (args.test_device_inventory is not None or not all(device_options[1:]) or
            not all(registered_options[:3]) or any(registered_options[3:]) or args.test_update_status_config is None or
            any((args.test_tls_cert,args.test_tls_key,args.test_summary_config,args.test_proof_directory)) or args.port<=0 or args.registered_public_output is not None):
            parser.error("Explicit registered TEST profile, ULA, fixed port, certificate pin and status gateway required.")
    elif provision_mode:
        if (any(device_options) or not args.registered_profile_root or not all(registered_options[3:]) or
            any(registered_options[1:3]) or any((args.test_tls_cert,args.test_tls_key,args.test_summary_config,
                                                 args.test_update_status_config,args.test_proof_directory)) or args.port!=0 or args.registered_public_output is not None):
            parser.error("Explicit new local TEST profile and approved device inventory required.")
    elif ((device_mode and not all(device_options)) or (not device_mode and any(device_options)) or any(registered_options) or args.registered_public_output is not None):
        parser.error("Device fixture requires explicit local inventory, IPv6 bind and separate TLS certificate/key.")
    if not 0 <= args.port <= 65535:
        parser.error("Port outside local range.")
    try:
        with verified_foundation(args.foundation_candidate):
            from lfc_foundation.config import load_config
            from lfc_foundation.security import TlsServerPolicy
            from .runtime import OwnerRuntime
            from .http_server import LocalServer
            config = load_config(args.config)
            if provision_mode or registered_mode or export_mode:
                from .identity.registered_operator import provision,serve,export
                return provision(args,config) if provision_mode else export(args,config) if export_mode else serve(args,config)
            runtime = OwnerRuntime(config)
            try:
                if not runtime.start()["ready"]:
                    raise RuntimeError("Diagnostic component unavailable.")
                if args.command == "doctor":
                    print(json.dumps(runtime.report()[1], sort_keys=True))
                    return 0
                if config.profile != "test" or args.test_tls_cert is None or args.test_tls_key is None:
                    raise ValueError("Explicit test profile and test certificate/key required.")
                policy = TlsServerPolicy(args.test_tls_cert.absolute(), args.test_tls_key.absolute())
                from .identity.fixture import owner_fixture
                summary=None
                if args.test_summary_config is not None:
                    if args.command not in ("owner-fixture","owner-device-fixture"):raise ValueError("Summary requires explicit test owner fixture")
                    from .summary.gateway import load_fixture_config
                    summary=load_fixture_config(args.test_summary_config)
                updates=None
                if args.test_update_status_config is not None:
                    if args.command not in ("owner-fixture","owner-device-fixture"):raise ValueError("Update status requires explicit test owner fixture")
                    from .updates.gateway import load_fixture_config
                    updates=load_fixture_config(args.test_update_status_config)
                if args.test_proof_directory is not None and args.command not in ("owner-fixture","owner-device-fixture"):raise ValueError("Local test proof renewal requires owner-fixture")
                fixture=owner_fixture(config,policy,summary=summary,updates=updates,proof_directory=args.test_proof_directory) if args.command in ("owner-fixture","owner-device-fixture") else nullcontext((None,{}))
                with fixture as (owner,metadata):
                    if device_mode:
                        from .identity.bound_inventory import load_inventory
                        from .identity.bound_provider import BoundOwnerProvider
                        from .device_http import BoundOwnerServer
                        bound=BoundOwnerProvider(config,owner,load_inventory(args.test_device_inventory,owner,metadata))
                        device_tls=TlsServerPolicy(args.test_device_tls_cert.absolute(),args.test_device_tls_key.absolute())
                        server=BoundOwnerServer(config,args.test_device_bind_ipv6,args.port,device_tls,bound)
                        host=server.bind
                        metadata={**metadata,"device_proof_required":True}
                    else:
                        server=LocalServer(args.port,runtime,policy,owner=owner)
                        host="127.0.0.1"
                    with server:
                        print(json.dumps({"service": SERVICE, "host": host, "port": server.server_port,
                                          "transport": "https", "profile": "test", **metadata}), flush=True)
                        def stop(_signum, _frame):
                            raise KeyboardInterrupt
                        signal.signal(signal.SIGTERM, stop)
                        try:
                            server.serve_forever(poll_interval=0.1)
                        except KeyboardInterrupt:
                            pass
                return 0
            finally:
                runtime.stop()
    except (OSError, ValueError, RuntimeError):
        print('{"code":"OWNER_START_FAILED"}', file=sys.stderr)
        return 2
