"""Actual bound P-256 proof and dedicated TLS wake lane, disposable journal."""
from pathlib import Path
from tempfile import TemporaryDirectory
from threading import Thread
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from lfc_owner.bootstrap import verified_foundation


def run(foundation):
    with verified_foundation(foundation), TemporaryDirectory() as d:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import ec
        from lfc_foundation.config import Config
        from lfc_foundation.ecosystem.wake_server import TestWakeControl, TestWakeServer
        from lfc_foundation.identity.owner_device import OwnerDevice
        from lfc_foundation.security import SecretValue, TlsClientPolicy, TlsServerPolicy
        from lfc_foundation.values import encode_canonical, new_id
        from lfc_owner.identity.bound_provider import BoundOwnerProvider
        from lfc_owner.identity.fixture import owner_fixture, SCOPES
        from lfc_owner.level0.wake_actions import BenchCheckActions
        from lfc_owner.updates.wake_gateway import BenchCheckGateway

        now = [1800000000]
        clock = lambda: now[0]
        root = Path(d); cert, key = root / "ca.pem", root / "key.pem"
        subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
                        "-out", str(cert), "-keyout", str(key), "-days", "1", "-subj", "/CN=synthetic-wake",
                        "-addext", "subjectAltName=IP:127.0.0.1",
                        "-addext", "basicConstraints=critical,CA:TRUE"],
                       capture_output=True, check=True, timeout=20)
        key.chmod(0o600)
        config = Config(profile="test")
        tls = TlsServerPolicy(cert, key)

        class LocalWake(TestWakeControl):
            def __init__(self):
                self.manifest = "a" * 64
                self.release = new_id()
                self.reads = 0; self.calls = []; self.receipts = {}; self.lose = False

            def review(self):
                self.reads += 1
                return {"manifest_sha256": self.manifest, "sequence": 1, "release_id": self.release}

            def queue(self, request_id, expected_manifest_sha256):
                self.calls.append(request_id)
                if expected_manifest_sha256 != self.manifest:
                    raise ValueError("Changed review.")
                if request_id not in self.receipts:
                    self.receipts[request_id] = {
                        "request_id": request_id, "manifest_sha256": self.manifest,
                        "queued_at": clock(), "expires_at": clock() + 1800, "claimed_at": None,
                        "status": "queued", "result": None,
                    }
                if self.lose:
                    self.lose = False
                    raise RuntimeError("Synthetic lost response after queue.")
                return self.receipts[request_id]

        with owner_fixture(config, tls, clock=clock) as (provider, meta):
            sessions = provider.sessions; org, event = meta["org_id"], meta["event_id"]
            entries = {}
            for client, peer in (("windows", "fd12::10"), ("android", "fd12::11")):
                token = Path(meta["proof_files"][client]).read_text().strip()
                principal = sessions.validators[client].authenticate(token)
                private = ec.generate_private_key(ec.SECP256R1())
                der = private.public_key().public_bytes(serialization.Encoding.DER,
                                                        serialization.PublicFormat.SubjectPublicKeyInfo)
                device = OwnerDevice(new_id(), principal.actor_id, f"lfc-owner-{client}-api", peer, der)
                entries[client] = (device, token, private, principal.subject)

            inventory = [e[0] for e in entries.values()]
            bound = BoundOwnerProvider(config, provider, inventory)
            local = LocalWake()
            proof = SecretValue(b"w" * 48)
            with TestWakeServer(local, proof, tls, org, event, profile="test", clock=clock) as server:
                worker = Thread(target=server.serve_forever, daemon=True); worker.start()
                origin = f"https://127.0.0.1:{server.server_port}"
                gateway = BenchCheckGateway(org, event, origin, TlsClientPolicy(ca_file=cert),
                                            lambda: proof, clock=clock)
                actions = BenchCheckActions(config, root / "wake-ledger", gateway, clock=clock)

                def path(client, command):
                    return f"/owner/v1/{client}/orgs/{org}/events/{event}/devices/{entries[client][0].device_id}/{command}"

                def invoke(client, command, body, token=None):
                    device, default, private, _ = entries[client]
                    token = default if token is None else token
                    target = path(client, command); raw = encode_canonical(body)
                    challenge = bound.challenge(device.ipv6, token, target, raw)
                    sig = private.sign(challenge.message, ec.ECDSA(hashes.SHA256()))
                    return bound.invoke(device.ipv6, token, target, raw, challenge.challenge_id, sig)

                secrets = {}
                def call(client, command, token=None, **body):
                    return invoke(client, command, {"session": secrets[client], **body}, token)

                def review(client, token=None):
                    request = new_id()
                    code, result = call(client, "bench-check-review", token, request_id=request)
                    assert code == 200, (code, result)
                    assert result["request_id"] == request and result["state"] == "previewed"
                    assert (result["client"], result["device_id"], result["org_id"], result["event_id"]) == (client, entries[client][0].device_id, org, event)
                    assert result["actor_id"] == entries[client][0].actor_id
                    assert result["receipt"] is None and result["activation_authorized"] is False
                    return request, result["review_digest"]

                def queue(client, exact, token=None):
                    return call(client, "bench-check-queue", token, request_id=exact[0], review_digest=exact[1])

                try:
                    for client in entries:
                        assert invoke(client, "enroll", {})[0] == 200
                        secrets[client] = invoke(client, "session-open", {})[1]["session"]
                    assert call("windows", "bench-check-review", request_id=new_id())[0] == 503
                    bound.configure_bench_check(actions)
                    assert provider.invoke(path("windows", "bench-check-review"), entries["windows"][1],
                        {"session": secrets["windows"], "request_id": new_id()})[0] == 404
                    assert provider.invoke(path("windows", "bench-check-queue"), entries["windows"][1],
                        {"session": secrets["windows"], "request_id": new_id(), "review_digest": "a"*64})[0] == 404
                    assert queue("windows", (new_id(), "a"*64))[0] == 403
                    exact = review("windows")
                    assert queue("android", exact)[0] == 403
                    assert queue("windows", (exact[0], "0"*64))[0] == 403
                    assert call("windows", "bench-check-queue", request_id=exact[0],
                                review_digest=exact[1], target="arbitrary")[0] == 403
                    limited = sessions.validators["windows"].introspector.issue(entries["windows"][3],
                                                                              "owner.bench-check.read")
                    assert queue("windows", exact, limited)[0] == 403
                    assert not local.calls

                    lost = review("android")
                    local.lose = True
                    code, unknown = queue("android", lost)
                    assert code == 200 and unknown["state"] == "unknown" and unknown["receipt"] is None
                    assert local.calls == [lost[0]]
                    assert call("windows", "bench-check-review", request_id=new_id())[0] == 403
                    assert queue("windows", exact)[0] == 403
                    assert local.calls == [lost[0]]
                    code, receipt = queue("android", lost)
                    assert code == 200 and receipt["state"] == "completed" and receipt["receipt"]["status"] == "queued"
                    assert local.calls == [lost[0], lost[0]]
                    assert queue("android", lost) == (200, receipt)
                    assert local.calls == [lost[0], lost[0]]

                    # Exact host drift prevents the original reviewed request.
                    local.manifest = "b" * 64
                    assert queue("windows", exact)[0] == 403
                    assert local.calls == [lost[0], lost[0]]
                    another = review("windows")
                    before = len(local.calls)
                    now[0] += 61
                    assert queue("windows", another)[0] == 403
                    assert len(local.calls) == before
                    fresh = sessions.validators["windows"].introspector.issue(entries["windows"][3], SCOPES)
                    assert queue("windows", another, fresh)[0] == 403  # review expiry independent of fresh proof
                    next_exact = review("windows", fresh)
                    code, win_receipt = queue("windows", next_exact, fresh)
                    assert code == 200 and win_receipt["state"] == "completed"
                    assert win_receipt["receipt"]["manifest_sha256"] == local.manifest

                    # Durable terminal receipt survives re-opening same private journal;
                    # no further host POST or read is required.
                    actions.close()
                    actions = BenchCheckActions(config, root / "wake-ledger", gateway, clock=clock)
                    bound = BoundOwnerProvider(config, provider, inventory)
                    bound.configure_bench_check(actions)
                    before = (local.reads, len(local.calls))
                    assert queue("windows", next_exact, fresh) == (200, win_receipt)
                    assert before == (local.reads, len(local.calls))
                    assert actions.db.execute("SELECT count(*) FROM audit WHERE op_id=? AND state='completed'",
                                              (next_exact[0],)).fetchone()[0] == 1
                    assert actions.db.execute("SELECT count(*) FROM audit WHERE op_id=? AND state='unknown'",
                                              (lost[0],)).fetchone()[0] == 1
                    irreversible = review("windows", fresh)
                    local.lose = True
                    assert queue("windows", irreversible, fresh)[1]["state"] == "unknown"
                    local.manifest = "c" * 64
                    assert queue("windows", irreversible, fresh)[0] == 403
                    now[0] += 61
                    newer = sessions.validators["windows"].introspector.issue(entries["windows"][3], SCOPES)
                    assert call("windows", "bench-check-review", newer, request_id=new_id())[0] == 403
                    assert actions._get(irreversible[0])[11] == "unknown"
                finally:
                    actions.close()
                    server.shutdown(); worker.join(3)
        print("Actual bound device proof + dedicated TLS bench check: exact scope, fresh owner MFA, review drift, lost-response same-ID reconciliation, durable terminal replay, and audit passed.")


if __name__ == "__main__":
    run(Path(sys.argv[1]).resolve())
