"""Verify exact independently reviewed development Foundation candidate before import."""
from contextlib import contextmanager
from importlib.resources import files
from pathlib import Path
import sys
import tempfile
from . import SERVICE
from .consume_pin import parse_pin, verify_pin


@contextmanager
def verified_foundation(candidate: Path):
    if any(n == "lfc_foundation" or n.startswith("lfc_foundation.") for n in sys.modules):
        raise ValueError("Foundation already imported before verification.")
    raw = files("lfc_owner").joinpath("foundation-pin.json").read_bytes()
    pin = parse_pin(raw, SERVICE)
    artifacts = verify_pin(candidate.absolute(), pin)
    with tempfile.TemporaryDirectory(prefix="lfc-owner-foundation-") as directory:
        package = Path(directory) / pin["artifacts"][0]["name"]
        package.write_bytes(artifacts[package.name])
        sys.path.insert(0, str(package))
        try:
            from lfc_foundation.version import VERSION
            if VERSION != pin["version"]:
                raise ValueError("Foundation version mismatch.")
            yield pin
        finally:
            sys.path.remove(str(package))
