"""Build independent owner Android portable Java archive or unsigned native APK."""
from argparse import ArgumentParser
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile,ZipInfo,ZIP_STORED
import base64,json,os,re,shutil,subprocess,sys,tempfile
from xml.etree import ElementTree
ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.consume_pin import parse_pin,verify_pin
from update_fixture_android import java_source
from update_source_pin import verify_update_sources
from bench_source_pin import verify_bench_source

ANDROID_CLIENT_VERSION="0.1.0-dev.24"
ANDROID_VERSION_CODE="24"

def artifact_name(pin,mode,manifest):
    """Require agreement between local artifact label and Android package metadata."""
    if pin.get("client_version")!=ANDROID_CLIENT_VERSION or mode not in ("apk","portable"):
        raise ValueError("Exact Android client artifact identity required")
    try:root=ElementTree.fromstring(manifest)
    except (ElementTree.ParseError,TypeError):raise ValueError("Invalid Android manifest") from None
    ns="{http://schemas.android.com/apk/res/android}"
    if root.tag!="manifest" or (root.get("package"),root.get(ns+"versionCode"),root.get(ns+"versionName"))!=("lfc.owner.android",ANDROID_VERSION_CODE,ANDROID_CLIENT_VERSION):
        raise ValueError("Android manifest identity mismatch")
    if mode=="portable":return f"lfc-owner-android-portable-{ANDROID_CLIENT_VERSION}.jar"
    return f"lfc-owner-android-{ANDROID_CLIENT_VERSION}-unsigned.apk"

def jar(classes,target):
    with ZipFile(target,"x") as z:
        for file in sorted(classes.rglob("*.class")):
            item=ZipInfo(file.relative_to(classes).as_posix(),(1980,1,1,0,0,0));item.compress_type=ZIP_STORED;item.create_system=3;item.external_attr=0o100644<<16
            z.writestr(item,file.read_bytes())

def javac():
    command=shutil.which("javac")
    if command:return [command]
    java=shutil.which("java")
    if not java:raise ValueError("JDK unavailable")
    return [java,"-m","jdk.compiler/com.sun.tools.javac.Main"]

def config_source(fixture):
    fields=["","","",""]
    if fixture is not None:
        obj=json.loads(fixture.read_text())
        if set(obj)!={"origin","org_id","event_id","test_ca_file"}:raise ValueError("Exact public fixture configuration required")
        if type(obj["origin"]) is not str or not re.fullmatch(r"https://127\.0\.0\.1:[0-9]{1,5}",obj["origin"]) or not 1<=int(obj["origin"].rsplit(":",1)[1])<=65535:raise ValueError("Loopback HTTPS required")
        for name in ("org_id","event_id"):
            if type(obj[name]) is not str or not re.fullmatch(r"[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}",obj[name]):raise ValueError("Invalid scoped fixture ID")
        cert=Path(obj["test_ca_file"]).read_bytes()
        if not 1<=len(cert)<=16000 or not re.fullmatch(rb"-----BEGIN CERTIFICATE-----\r?\n[A-Za-z0-9+/=\r\n]+-----END CERTIFICATE-----\r?\n?",cert):raise ValueError("Only one public certificate may enter APK")
        fields=[obj["origin"],obj["org_id"],obj["event_id"],base64.b64encode(cert).decode()]
    return "package lfc.owner.android; final class FixtureConfig {static boolean enabled(){return "+str(fixture is not None).lower()+";}"+ "".join("static final String "+name+"="+json.dumps(value)+";" for name,value in zip(("ORIGIN","ORG","EVENT","CA"),fields))+"}"

def build(candidate,provider,out,mode,sdk=None,fixture=None,update_fixture=None):
    verify_pin(candidate.absolute(),parse_pin((ROOT/"src/lfc_owner/foundation-pin.json").read_bytes(),"LFC-Thor-Master-Control-Panel"))
    verify_update_sources(ROOT,"android")
    verify_bench_source(ROOT)
    proof_pin=json.loads((ROOT/"config/native-owner-device-proof-pin.json").read_text())
    proof_source=ROOT/proof_pin["path"]
    if (proof_pin["provider"]!="LFC-Foundation" or proof_pin["provider_version"]!="0.1.0-dev.60"
            or proof_pin["provider_commit"]!="3778ff94afa92e5833d7b89a97939f2959c2dfd1"
            or sha256(proof_source.read_bytes()).hexdigest()!=proof_pin["sha256"]):
        raise ValueError("Owner device proof source differs from exact reviewed Foundation pin.")
    pin=json.loads((ROOT/"config/owner-android-pin.json").read_text())
    if sha256(provider.read_bytes()).hexdigest()!=pin["provider_sha256"]:raise ValueError("Wrong owner service")
    with ZipFile(provider) as z:contract=z.read("lfc_owner/identity/owner-session-v1.json")
    if sha256(contract).hexdigest()!=pin["contract_sha256"] or contract!=(ROOT/"src/lfc_owner/identity/owner-session-v1.json").read_bytes():raise ValueError("Wrong owner contract")
    with ZipFile(provider) as z:extension=z.read("lfc_owner/identity/owner-update-status-v1.json")
    if sha256(extension).hexdigest()!=pin["update_extension_sha256"] or extension!=(ROOT/"src/lfc_owner/identity/owner-update-status-v1.json").read_bytes():raise ValueError("Wrong update extension")
    with ZipFile(provider) as z:level0=z.read("lfc_owner/identity/owner-level0-v1.json")
    if sha256(level0).hexdigest()!=pin["level0_extension_sha256"] or level0!=(ROOT/"src/lfc_owner/identity/owner-level0-v1.json").read_bytes():raise ValueError("Wrong bound Level 0 extension")
    l0=json.loads(level0)
    if l0["schema_version"]!=1 or not l0["bound_only"] or l0["profile"]!="test" or l0["operations_enabled"] or l0["promotion_listing_fields"]!=["candidate","compatible","installed","promote_eligible","rollback","rollback_eligible","target"]:raise ValueError("Invalid bound Level 0 extension")
    with ZipFile(provider) as z:wake=z.read("lfc_owner/identity/owner-bench-check-v1.json")
    if sha256(wake).hexdigest()!=pin["bench_check_extension_sha256"] or wake!=(ROOT/"src/lfc_owner/identity/owner-bench-check-v1.json").read_bytes():raise ValueError("Wrong bound bench check extension")
    wc=json.loads(wake)
    if wc!={"schema_version":1,"profile":"test","bound_only":True,"actions_dispatch_authorized":False,"activation_authorized":False,"commands":{"bench-check-review":{"fields":["request_id","session"],"scope":"owner.bench-check.read"},"bench-check-queue":{"fields":["request_id","review_digest","session"],"scope":"owner.bench-check.queue"}}}:raise ValueError("Invalid bench check extension")
    with ZipFile(provider) as z:host=z.read("lfc_owner/identity/owner-server-host-sample-v1.json")
    if sha256(host).hexdigest()!=pin["host_extension_sha256"] or host!=(ROOT/"src/lfc_owner/identity/owner-server-host-sample-v1.json").read_bytes():raise ValueError("Wrong host sample extension")
    objhost=json.loads(host)
    if objhost["version"]!=pin["host_extension_version"] or objhost["command"]!="server-diagnostics" or objhost["scope"]!="owner.server.diagnostics" or objhost["operations_enabled"]:raise ValueError("Invalid host sample extension")
    ext=json.loads(extension)
    if ext["version"]!=pin["update_extension_version"] or ext["command"]!="update-status" or ext["scope"]!="owner.update.read" or ext["operations_enabled"]:raise ValueError("Invalid update contract")
    obj=json.loads(contract)
    if obj["version"]!=pin["contract_version"] or obj["client_audiences"]["android"]!=pin["audience"] or obj["profile"]!="test" or obj["owner_operations_enabled"]:raise ValueError("Invalid native owner contract")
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
    name=artifact_name(pin,mode,(ROOT/"native/android/src/main/AndroidManifest.xml").read_bytes())
    out=out.absolute();out.mkdir(parents=True,exist_ok=True)
    target=out/name
    if target.exists():raise ValueError("Use empty artifact destination")
    source=ROOT/"native/android/src";common=sorted((source/"main/java/lfc/owner/android/api").glob("*.java"))+sorted((source/"main/java/lfc/update").glob("*.java"))+[source/"main/java/lfc/bench/BenchProfile.java",proof_source]
    with tempfile.TemporaryDirectory(prefix="lfc-owner-android-") as temp:
        work=Path(temp);classes=work/"classes";classes.mkdir();args=["-source","8","-target","8","-Xlint:all,-options","-Werror"]
        if mode=="portable":
            if fixture is not None or update_fixture is not None:raise ValueError("Portable requires runtime fixture")
            subprocess.run([*javac(),*args,"-d",str(classes),*(str(p) for p in common),str(source/"portable/java/lfc/owner/android/PortableMain.java")],check=True,timeout=120)
            jar(classes,target)
        else:
            if sdk is None:raise ValueError("Explicit SDK required")
            sdk=sdk.absolute();android=sdk/"platforms/android-35/android.jar";tools=sdk/"build-tools/35.0.0"
            if not android.is_file() or not all((tools/n).is_file() for n in ("d8","aapt2","zipalign","core-lambda-stubs.jar")):raise ValueError("SDK 35/build-tools 35.0.0 unavailable")
            config=work/"FixtureConfig.java";config.write_text(config_source(fixture))
            update_config=work/"FixtureUpdateConfig.java";update_config.write_text(java_source(update_fixture,"lfc.owner.android","owner-android"))
            files=common+sorted((source/"main/java/lfc/owner/android").glob("*.java"))+[config,update_config]
            subprocess.run([*javac(),*args,"-bootclasspath",os.pathsep.join((str(tools/"core-lambda-stubs.jar"),str(android))),"-d",str(classes),*(str(p) for p in files)],check=True,timeout=120)
            compiled=work/"classes.jar";jar(classes,compiled);dex=work/"dex";dex.mkdir()
            subprocess.run([str(tools/"d8"),"--min-api","26","--lib",str(android),"--output",str(dex),str(compiled)],check=True,timeout=120)
            resource=work/"resources.apk"
            subprocess.run([str(tools/"aapt2"),"link","-o",str(resource),"-I",str(android),"--manifest",str(source/"main/AndroidManifest.xml")],check=True,timeout=120)
            unaligned=work/"unaligned.apk"
            with ZipFile(resource) as inp,ZipFile(unaligned,"x") as outzip:
                for original in sorted(inp.infolist(),key=lambda i:i.filename):
                    item=ZipInfo(original.filename,(1980,1,1,0,0,0));item.compress_type=original.compress_type;outzip.writestr(item,inp.read(original))
                for f in sorted(dex.glob("classes*.dex")):
                    item=ZipInfo(f.name,(1980,1,1,0,0,0));item.compress_type=ZIP_STORED;outzip.writestr(item,f.read_bytes())
            subprocess.run([str(tools/"zipalign"),"-f","4",str(unaligned),str(target)],check=True,timeout=120)
            with ZipFile(target) as z:
                if not {"AndroidManifest.xml","classes.dex"}<=set(z.namelist()):raise ValueError("Incomplete APK")
    print(sha256(target.read_bytes()).hexdigest(),target);return target

if __name__=="__main__":
    p=ArgumentParser(description=__doc__);p.add_argument("--candidate",type=Path,required=True);p.add_argument("--provider",type=Path,required=True);p.add_argument("--output-dir",type=Path,required=True);p.add_argument("--mode",choices=("portable","apk"),required=True);p.add_argument("--sdk",type=Path);p.add_argument("--test-fixture",type=Path);p.add_argument("--test-update-config",type=Path)
    a=p.parse_args();build(a.candidate,a.provider,a.output_dir,a.mode,a.sdk,a.test_fixture,a.test_update_config)
