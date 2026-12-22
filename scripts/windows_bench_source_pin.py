from pathlib import Path
from hashlib import sha256
import json
def verify_bench_sources(root,curl=None):
    p=json.loads((Path(root)/"config/native-windows-bench-source-pin.json").read_text())
    expected={f"native/windows/bench/{n}" for n in ("bench_profile.cpp","bench_profile.hpp","bench_profile_cng.cpp","bench_profile_cng.hpp","bench_routes.cpp","bench_routes.hpp","bench_tls.cpp","bench_tls.hpp","bench_tls_curl.cpp","bench_tls_internal.hpp","THIRD_PARTY_CURL.txt")}
    if set(p)!={"provider","provider_version","provider_commit","curl_source_sha256","curl_static_sha256","files"} or p["provider"]!="LFC-Foundation" or p["provider_version"]!="0.1.0-dev.34" or p["provider_commit"]!="0fd763f966c1ea17622b13f37fa4b5f2df47d5fc" or set(p["files"])!=expected:raise ValueError("Invalid independent bench source pin")
    for name,want in p["files"].items():
        file=Path(root)/name
        if file.is_symlink() or sha256(file.read_bytes()).hexdigest()!=want:raise ValueError("Bench source mismatch")
    if curl is not None:
        lib=Path(curl)/"libcurl.a"
        if lib.is_symlink() or sha256(lib.read_bytes()).hexdigest()!=p["curl_static_sha256"] or p["curl_static_sha256"]!="231398da633930727b4f9cc239643a311033cb74b057304665eae146ed886982":raise ValueError("Exact static Schannel libcurl required")
