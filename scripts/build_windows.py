"""Verify the exact owner service/contract and Foundation pins, produce native or portable client."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
import json,shutil,subprocess,tempfile,sys
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.consume_pin import parse_pin,verify_pin
from update_fixture import cpp_source
from update_source_pin import verify_update_sources
from windows_bench_source_pin import verify_bench_sources

WINDOWS_CLIENT_VERSION="0.1.0-dev.27"


def artifact_name(pin,mode):
    """Keep the current local build identity separate from prior artifacts."""
    identity=(ROOT/"native/windows/api/client_identity.hpp").read_text()
    if (f'client_version[]="{WINDOWS_CLIENT_VERSION}";' not in identity
        or identity.count(f'| {WINDOWS_CLIENT_VERSION.removeprefix("0.1.0-")} |')!=2):
        raise ValueError("Compiled Windows display identity mismatch")
    if pin.get("client_version")!=WINDOWS_CLIENT_VERSION or mode not in ("windows","portable"):
        raise ValueError("Exact Windows client artifact identity required")
    if mode=="windows":
        return f"lfc-owner-windows-{WINDOWS_CLIENT_VERSION}.exe"
    return f"lfc-owner-windows-portable-{WINDOWS_CLIENT_VERSION}"


def build(candidate,provider,out,mode,compiler=None,update_fixture=None,curl=None):
    upstream=parse_pin((ROOT/"src/lfc_owner/foundation-pin.json").read_bytes(),"LFC-Thor-Master-Control-Panel")
    verify_pin(candidate.absolute(),upstream)
    verify_update_sources(ROOT,"windows")
    verify_bench_sources(ROOT,curl if mode=="windows" else None)
    device_pin=json.loads((ROOT/"config/native-windows-owner-device-proof-pin.json").read_text())
    if (device_pin["provider"]!="LFC-Foundation" or device_pin["provider_version"]!="0.1.0-dev.60" or device_pin["provider_commit"]!="3778ff94afa92e5833d7b89a97939f2959c2dfd1") or set(device_pin["files"])!={"native/windows/connector/owner_device_proof.cpp","native/windows/connector/owner_device_proof.hpp"}:
        raise ValueError("Exact owner proof source pin required.")
    for path,digest in device_pin["files"].items():
        if sha256((ROOT/path).read_bytes()).hexdigest()!=digest:raise ValueError("Owner proof source changed.")
    if mode=="windows" and curl is None:raise ValueError("Exact static curl required")
    pin=json.loads((ROOT/"config/owner-windows-pin.json").read_text())
    if sha256(provider.read_bytes()).hexdigest()!=pin["provider_sha256"]:raise ValueError("Wrong provider package")
    with ZipFile(provider) as z:
        contract=z.read("lfc_owner/identity/owner-session-v1.json")
    if sha256(contract).hexdigest()!=pin["contract_sha256"] or contract!=(ROOT/"src/lfc_owner/identity/owner-session-v1.json").read_bytes():raise ValueError("Wrong contract")
    with ZipFile(provider) as z:level0=z.read("lfc_owner/identity/owner-level0-v1.json")
    if sha256(level0).hexdigest()!=pin["level0_extension_sha256"] or level0!=(ROOT/"src/lfc_owner/identity/owner-level0-v1.json").read_bytes():raise ValueError("Wrong Level 0 contract")
    objlevel=json.loads(level0)
    if objlevel["schema_version"]!=1 or objlevel["profile"]!="test" or objlevel["bound_only"] is not True or objlevel["operations_enabled"] is not False or objlevel["promotion_listing_fields"]!=["candidate","compatible","installed","promote_eligible","rollback","rollback_eligible","target"]:raise ValueError("Invalid Level 0 contract")
    with ZipFile(provider) as z:bench_check=z.read("lfc_owner/identity/owner-bench-check-v1.json")
    if sha256(bench_check).hexdigest()!=pin["bench_check_extension_sha256"] or bench_check!=(ROOT/"src/lfc_owner/identity/owner-bench-check-v1.json").read_bytes():raise ValueError("Wrong bound bench check contract")
    bc=json.loads(bench_check)
    if bc!={"schema_version":1,"profile":"test","bound_only":True,"actions_dispatch_authorized":False,"activation_authorized":False,"commands":{"bench-check-review":{"fields":["request_id","session"],"scope":"owner.bench-check.read"},"bench-check-queue":{"fields":["request_id","review_digest","session"],"scope":"owner.bench-check.queue"}}}:raise ValueError("Invalid bound bench check extension")
    with ZipFile(provider) as z:extension=z.read("lfc_owner/identity/owner-update-status-v1.json")
    if sha256(extension).hexdigest()!=pin["update_extension_sha256"] or extension!=(ROOT/"src/lfc_owner/identity/owner-update-status-v1.json").read_bytes():raise ValueError("Wrong update extension")
    with ZipFile(provider) as z:host=z.read("lfc_owner/identity/owner-server-host-sample-v1.json")
    if sha256(host).hexdigest()!=pin["host_extension_sha256"] or host!=(ROOT/"src/lfc_owner/identity/owner-server-host-sample-v1.json").read_bytes():raise ValueError("Wrong host sample extension")
    objhost=json.loads(host)
    if objhost["version"]!=pin["host_extension_version"] or objhost["command"]!="server-diagnostics" or objhost["scope"]!="owner.server.diagnostics" or objhost["operations_enabled"]:raise ValueError("Invalid host sample extension")
    ext=json.loads(extension)
    if ext["version"]!=pin["update_extension_version"] or ext["command"]!="update-status" or ext["scope"]!="owner.update.read" or ext["operations_enabled"]:raise ValueError("Invalid update contract")
    obj=json.loads(contract)
    if obj["version"]!=pin["contract_version"] or obj["client_audiences"]["windows"]!=pin["audience"] or obj["profile"]!="test" or obj["owner_operations_enabled"]:raise ValueError("Owner contract mismatch")
    for name,key in (("owner-registered-login-v1.json","registered_login_contract_sha256"),("owner-registered-profile-v1.json","registered_profile_contract_sha256")):
        with ZipFile(provider) as z:raw=z.read("lfc_owner/identity/"+name)
        if sha256(raw).hexdigest()!=pin[key] or raw!=(ROOT/"src/lfc_owner/identity"/name).read_bytes():raise ValueError("Wrong registered owner contract")
    with ZipFile(provider) as archive:diagnostics=archive.read("lfc_owner/identity/owner-registered-diagnostics-v1.json")
    if (sha256(diagnostics).hexdigest()!=pin["registered_diagnostics_contract_sha256"]
            or diagnostics!=(ROOT/"src/lfc_owner/identity/owner-registered-diagnostics-v1.json").read_bytes()):
        raise ValueError("Wrong registered diagnostics contract")
    from report_source_pin import verify_report_sources
    verify_report_sources(ROOT,provider,pin)
    from store_inventory_source_pin import verify_store_inventory_sources
    verify_store_inventory_sources(ROOT,provider,pin)
    name=artifact_name(pin,mode)
    out=out.absolute();out.mkdir(parents=True,exist_ok=True)
    artifact=out/name
    if artifact.exists():raise ValueError("Empty build destination required")
    common=["api/client.cpp","api/level0.cpp","api/bench_check.cpp","api/operation_journal.cpp","api/presentation.cpp","api/resource_views.cpp","api/json.cpp","api/transport_common.cpp","api/update_status.cpp","api/host_sample.cpp","api/report_view.cpp","api/store_inventory_view.cpp","connector/owner_device_proof.cpp","connector/bound_transport.cpp"]
    native=ROOT/"native/windows"
    flags=["-std=c++20","-Wall","-Wextra","-Werror","-O2","-ffile-prefix-map="+str(ROOT)+"=."]
    if mode=="windows":
        compiler=compiler or shutil.which("x86_64-w64-mingw32-clang++")
        if not compiler:raise ValueError("Verified Windows compiler required")
        compiler=str(Path(compiler).absolute())
        tool=json.loads((ROOT/"config/windows-cross-toolchain.json").read_text())
        version=subprocess.check_output([compiler,"--version"],text=True)
        if tool["llvm"] not in version:raise ValueError("Windows compiler version mismatch")
        src=common+["win32/secure_transport.cpp","win32/vault.cpp","win32/operation_vault.cpp","win32/workspace.cpp","win32/registered_workspace.cpp","win32/main.cpp","win32/bound_device_key.cpp"]+[f"update/update_{name}.cpp" for name in ("receipt","source","cng","winhttp","stage","win_store","bench")]
        src+=[f"bench/{name}.cpp" for name in ("bench_profile","bench_profile_cng","bench_routes","bench_tls","bench_tls_curl","bench_import")]
        flags+=["-DCURL_STATICLIB","-I",str(curl.absolute()/"include"),"-DUNICODE","-D_UNICODE","-D_WIN32_WINNT=0x0A00","-DWINVER=0x0A00"]
        libraries=[str(curl.absolute()/"libcurl.a"),"-municode","-mwindows","-static","-luser32","-lwinhttp","-lbcrypt","-lncrypt","-ladvapi32","-lgdi32","-lcrypt32","-lcomdlg32","-lole32","-lshell32","-luuid","-lsecur32","-lws2_32","-liphlpapi","-Wl,--no-insert-timestamp"]
    else:
        if update_fixture is not None:raise ValueError("Portable requires runtime fixture")
        compiler=compiler or shutil.which("g++")
        if not compiler:raise ValueError("Portable compiler required")
        compiler=str(Path(compiler).absolute())
        src=common+["api/curl_transport.cpp","api/portable_main.cpp"];libraries=["-lcurl"]
    with tempfile.TemporaryDirectory() as work:
        work=Path(work)
        if mode=="windows":(work/"fixture_update_config.hpp").write_text(cpp_source(update_fixture,"owner-windows"));flags+=["-I",str(work),"-I",str(native/"update"),"-I",str(native/"bench")]
        subprocess.run([compiler,*flags,*[str(native/s) for s in src],*libraries,"-o",str(artifact)],cwd=work,check=True,timeout=600 if mode=="windows" else 300)
    if mode=="windows" and artifact.read_bytes()[:2]!=b"MZ":raise ValueError("Not an EXE")
    print(sha256(artifact.read_bytes()).hexdigest(),artifact)
    return artifact

if __name__=="__main__":
    parser=ArgumentParser(description=__doc__);parser.add_argument("--candidate",type=Path,required=True);parser.add_argument("--provider",type=Path,required=True);parser.add_argument("--output-dir",type=Path,required=True);parser.add_argument("--mode",choices=("windows","portable"),required=True);parser.add_argument("--compiler");parser.add_argument("--test-update-config",type=Path);parser.add_argument("--curl",type=Path)
    args=parser.parse_args();build(args.candidate,args.provider,args.output_dir,args.mode,args.compiler,args.test_update_config,args.curl)
