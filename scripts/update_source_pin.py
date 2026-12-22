"""Verify independent exact LFC Foundation native updater source pin."""
from pathlib import Path
import hashlib,json

def verify_update_sources(root,lane):
    if lane=="android":
        pin=json.loads((Path(root)/"config/native-update-source-pin-android.json").read_text())
        expected={"scripts/update_fixture_android.py",*[f"native/android/src/main/java/lfc/update/{name}.java" for name in ("NativeOffer","NativeOfferSource","NativeStage")]}
        if set(pin)!={"provider","provider_version","provider_commit","files"} or pin["provider"]!="LFC-Foundation" or pin["provider_version"]!="0.1.0-dev.31" or pin["provider_commit"]!="62ba787dab4d1431462d88345bdf7f66af7040f7" or set(pin["files"])!=expected:
            raise ValueError("Invalid independent Android source pin")
        for name,digest in pin["files"].items():
            path=Path(root)/name
            if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError("Android update source pin mismatch")
        return
    pin=json.loads((Path(root)/"config/native-update-source-pin.json").read_text())
    if set(pin)!={"provider","provider_version","provider_commit","files"} or pin["provider"]!="LFC-Foundation" or pin["provider_version"]!="0.1.0-dev.28" or pin["provider_commit"]!="f4073865bbc28199026bd06ea72997a9f838638f":
        raise ValueError("Invalid native update source pin")
    groups=pin["files"]
    expected={
        "android":{"scripts/update_fixture.py",*[f"native/android/src/main/java/lfc/update/{name}.java" for name in ("NativeOffer","NativeOfferSource","NativeStage")]},
        "windows":{"scripts/update_fixture.py",*[f"native/windows/update/update_{name}.{ext}" for name in ("receipt","source","cng","winhttp") for ext in ("cpp","hpp")]},
    }
    if type(groups) is not dict or set(groups)!=set(expected) or lane not in groups or set(groups[lane])!=expected[lane]:raise ValueError("Missing or unexpected update lane source pin")
    for name,digest in groups[lane].items():
        path=Path(root)/name
        if path.is_symlink() or not path.is_file() or hashlib.sha256(path.read_bytes()).hexdigest()!=digest:raise ValueError("Native update source pin mismatch: "+name)
