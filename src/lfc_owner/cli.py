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
    parser.add_argument("command", choices=("doctor", "serve", "owner-fixture"))
    args = parser.parse_args()
    if not 0 <= args.port <= 65535:
        parser.error("Port outside local range.")
    try:
        with verified_foundation(args.foundation_candidate):
            from lfc_foundation.config import load_config
            from lfc_foundation.security import TlsServerPolicy
            from .runtime import OwnerRuntime
            from .http_server import LocalServer
            config = load_config(args.config)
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
                    if args.command!="owner-fixture":raise ValueError("Summary requires explicit test owner fixture")
                    from .summary.gateway import load_fixture_config
                    summary=load_fixture_config(args.test_summary_config)
                updates=None
                if args.test_update_status_config is not None:
                    if args.command!="owner-fixture":raise ValueError("Update status requires explicit test owner fixture")
                    from .updates.gateway import load_fixture_config
                    updates=load_fixture_config(args.test_update_status_config)
                if args.test_proof_directory is not None and args.command!="owner-fixture":raise ValueError("Local test proof renewal requires owner-fixture")
                fixture=owner_fixture(config,policy,summary=summary,updates=updates,proof_directory=args.test_proof_directory) if args.command=="owner-fixture" else nullcontext((None,{}))
                with fixture as (owner,metadata), LocalServer(args.port, runtime, policy,owner=owner) as server:
                    print(json.dumps({"service": SERVICE, "host": "127.0.0.1", "port": server.server_port,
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
