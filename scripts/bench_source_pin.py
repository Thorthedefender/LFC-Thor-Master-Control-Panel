from pathlib import Path
from hashlib import sha256
import json

def verify_bench_source(root):
    pin=json.loads((Path(root)/"config/native-bench-source-pin.json").read_text())
    if set(pin)!={"provider","provider_version","provider_commit","path","sha256"} or pin["provider"]!="LFC-Foundation" or pin["provider_version"]!="0.1.0-dev.31" or pin["provider_commit"]!="62ba787dab4d1431462d88345bdf7f66af7040f7" or pin["path"]!="native/android/src/main/java/lfc/bench/BenchProfile.java":raise ValueError("Invalid owner profile source pin")
    source=Path(root)/pin["path"]
    if source.is_symlink() or sha256(source.read_bytes()).hexdigest()!=pin["sha256"]:raise ValueError("Owner profile source differs")
