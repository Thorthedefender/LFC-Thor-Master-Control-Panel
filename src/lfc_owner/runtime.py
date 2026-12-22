"""Use Foundation lifecycle and exact contract to report local scaffold readiness."""
from importlib.resources import files
import json
from lfc_foundation.contracts import compile_contract, validate_payload
from lfc_foundation.framework import Application, ComponentSpec
from lfc_foundation.version import VERSION as FOUNDATION_VERSION
from . import SERVICE, VERSION


class DiagnosticComponent:
    def __init__(self):
        self.contract = None

    def start(self, context):
        context.checkpoint()
        contract = compile_contract(json.loads(files("lfc_owner").joinpath("health-contract.json").read_text()))
        if contract.provider != SERVICE:
            raise ValueError("Unsupported provider.")
        self.contract = contract

    def stop(self, context):
        self.contract = None

    def healthy(self, context):
        return self.contract is not None


class OwnerRuntime:
    def __init__(self, config):
        self.config = config
        self.component = DiagnosticComponent()
        self.app = Application(config)
        self.app.add_component(ComponentSpec("owner-diagnostic-contract", self.component))

    def start(self):
        return self.app.start()

    def stop(self):
        return self.app.stop()

    def report(self, readiness=False):
        result = {
            "service": SERVICE,
            "version": VERSION,
            "foundation_version": FOUNDATION_VERSION,
            "ready": self.app.health()["ready"],
            "profile": self.config.profile,
            "network_scope": "loopback-tls-only",
            "owner_operations_enabled": False,
        }
        status = 503 if readiness and not result["ready"] else 200
        if self.component.contract is not None:
            operation = self.component.contract.operation("getReadiness" if readiness else "getHealth")
            validate_payload(operation.responses[str(status)], result)
        return status, result
