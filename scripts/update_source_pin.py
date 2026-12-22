"""Verify independent exact LFC Foundation native updater source pin."""
from pathlib import Path
import hashlib,json

def verify_update_sources(root,lane):
    if lane=="android":
        pin=json.loads((Path(root)/"config/native-update-source-pin-android.json").read_text())
        expected={"scripts/update_fixture_android.py",*[f"native/android/src/main/java/lfc/update/{name}.java" for name in ("NativeOffer","NativeOfferSource","NativeStage")]}
        if set(pin)!={"provider","provider_version","provider_commit","files"} or pin["provider"]!="LFC-Foundation" or pin["provider_version"]!="0.1.0-dev.37" or pin["provider_commit"]!="37452178a9ed45f3968b62f8f038d54a66ade72b" or set(pin["files"])!=expected:
            raise ValueError("Invalid independent Android source pin")
        for name,digest in pin["files"].items():
            path=Path(root)/name
            if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError("Android update source pin mismatch")
        return
    if lane!="windows":raise ValueError("Unknown native lane")
    pin=json.loads((Path(root)/"config/native-update-source-pin.json").read_text())
    expected={"scripts/update_fixture.py",*[f"native/windows/update/update_{name}.{ext}" for name in ("receipt","source","cng","winhttp","stage","win_store","bench") for ext in ("cpp","hpp")]}
    if set(pin)!={"provider","provider_version","provider_commit","files"} or pin["provider"]!="LFC-Foundation" or pin["provider_version"]!="0.1.0-dev.37" or pin["provider_commit"]!="37452178a9ed45f3968b62f8f038d54a66ade72b" or set(pin["files"])!=expected:
        raise ValueError("Invalid independent Windows source pin")
    for name,digest in pin["files"].items():
        path=Path(root)/name
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError("Windows update source pin mismatch")
