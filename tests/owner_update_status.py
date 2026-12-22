"""Actual packaged owner client-to-service scope through real Foundation test host status."""
from pathlib import Path
from copy import deepcopy
import json,select,ssl,subprocess,sys,tempfile,urllib.request,urllib.error,uuid
ROOT=Path(__file__).resolve().parents[1]
def uid():return str(uuid.uuid4())
def test_renderers(root,org,event):
    lanes=("foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared","staff-service",
           "registration-service","website-service","owner-service","staff-windows","attendee-staff-android","owner-windows","owner-android")
    current={"sequence":1,"release_id":uid(),"components":{lane:"0.1.0-dev.9" for lane in lanes}}
    baseline={"contract_version":"1.0.0","profile":"test","org_id":org,"event_id":event,"sampled_at_epoch":100,
        "update":{"schema_version":1,"profile":"test","status":"available","channel":"development-test",
            "host_platform":"linux-x86_64-cpython312","current":current,"pending":None,"highwater":1,
            "blocked":False,"journal_result":"activated","live_health_verified":False}}
    cases=[(baseline,"Committed sequence 1")]
    arm_case=deepcopy(baseline);arm_case["update"]["host_platform"]="linux-armv7-cpython313";cases.append((arm_case,"linux-armv7-cpython313"))
    pending=deepcopy(baseline);pending["update"].update(pending=current|{"sequence":2},highwater=2,journal_result="activating")
    cases.append((pending,"Pending sequence 2"))
    blocked=deepcopy(baseline);blocked["update"].update(highwater=2,blocked=True,journal_result="manual-recovery-required")
    cases.append((blocked,"Manual recovery required."))
    busy=deepcopy(baseline);busy["update"].update(status="busy",channel=None,host_platform=None,current=None,
        pending=None,highwater=None,blocked=None,journal_result=None)
    cases.append((busy,"No cached release shown."))
    rejected=[baseline|{"sampled_at_epoch":69},baseline|{"event_id":uid()},baseline|{"private_path":"/private"}]
    for invalid in ({"status":"busy"},{"live_health_verified":True},{"highwater":0},{"blocked":True},{"host_platform":"linux-armv7-cpython314"},
        {"current":current|{"path":"/private"}},{"current":current|{"components":current["components"]|{"owner-service":"/private"}}}):
        rejected.append(baseline|{"update":baseline["update"]|invalid})
    cases.extend((value,None) for value in rejected)
    commands=[[str(next((root/"windows").iterdir()))],
        ["java","-cp",str(next((root/"android").glob("*.jar"))),"lfc.owner.android.PortableMain"]]
    fixture=root/"renderer.json"
    for envelope,wanted in cases:
        fixture.write_text(json.dumps(envelope))
        for command in commands:
            result=subprocess.run([*command,"validate-update-json",str(fixture),org,event],capture_output=True,text=True,timeout=8)
            if wanted is None:assert result.returncode==2 and not result.stdout,(wanted,result.stdout,result.stderr)
            else:assert result.returncode==0 and wanted in result.stdout,(wanted,result.stdout,result.stderr)

def run(candidate,updater,native=False,arm=False):
    with tempfile.TemporaryDirectory(prefix="lfc-owner-update-status-") as temp:
        root=Path(temp);cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-owner-update-status","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20)
        key.chmod(0o600)
        org,event=uid(),uid()
        helper=[sys.executable,str(ROOT/"tests/update_provider_fixture.py"),str(updater),str(candidate),str(root),str(cert),str(key),org,event]+(["arm313"] if arm else [])
        with subprocess.Popen(helper,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as host:
            try:
                assert select.select([host.stdout],[],[],45)[0],"host startup deadline"
                line=host.stdout.readline()
                if not line:raise RuntimeError(host.stderr.read())
                info=json.loads(line)
                status_config=root/"status-config.json"
                status_config.write_text(json.dumps({"org_id":org,"event_id":event,"ca_file":cert.name,"origin":info["origin"],"read_proof":"host-read-proof.txt"}))
                status_config.chmod(0o600)
                config=root/"config.json";config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
                subprocess.run([sys.executable,str(ROOT/"scripts/build.py"),"--output-dir",str(root/"build")],check=True,capture_output=True,timeout=15)
                package=next((root/"build").glob("*.pyz"))
                if native:
                    for lane in ("windows","android"):
                        subprocess.run([sys.executable,str(ROOT/f"scripts/build_{lane}.py"),"--candidate",str(candidate),"--provider",str(package),"--output-dir",str(root/lane),"--mode","portable"],check=True,timeout=120)
                    test_renderers(root,org,event)
                args=[sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(config),"--test-tls-cert",str(cert),"--test-tls-key",str(key),"--test-update-status-config",str(status_config),"owner-fixture"]
                with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True) as owner:
                    try:
                        assert select.select([owner.stdout],[],[],10)[0],"owner startup deadline"
                        line=owner.stdout.readline()
                        if not line:raise RuntimeError(owner.stderr.read())
                        meta=json.loads(line);assert (meta["org_id"],meta["event_id"])==(org,event)
                        origin=f"https://127.0.0.1:{meta['port']}"
                        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                        proofs={client:Path(path).read_text() for client,path in meta["proof_files"].items()}
                        devices={client:uid() for client in proofs}
                        def call(client,command,body=None,proof=None,target_event=event):
                            target=f"/owner/v1/{client}/orgs/{org}/events/{target_event}/devices/{devices.get(client,devices['windows'])}/{command}"
                            request=urllib.request.Request(origin+target,data=json.dumps(body or {},sort_keys=True,separators=(",",":")).encode(),headers={"Authorization":"Bearer "+(proof or proofs.get(client,proofs["windows"])),"Content-Type":"application/json"})
                            try:
                                with opener.open(request,timeout=5) as response:return response.status,json.load(response)
                            except urllib.error.HTTPError as error:return error.code,json.load(error)
                        sessions={}
                        for client in proofs:
                            assert call(client,"enroll")[0]==200
                            sessions[client]=call(client,"session-open")[1]["session"]
                            result=call(client,"update-status",{"session":sessions[client]})
                            assert result[0]==200,result
                            report=result[1]["update"];assert report["status"]=="available" and report["journal_result"]=="activated"
                            assert report["current"]["release_id"]==info["release_id"]
                            assert report["host_platform"]==("linux-armv7-cpython313" if arm else "linux-x86_64-cpython312")
                            assert report["current"]["components"]["owner-service"]==("0.1.0-dev.11" if arm else "0.1.0-dev.9")
                            assert report["live_health_verified"] is False
                            assert str(root) not in json.dumps(result) and (root/"host-read-proof.txt").read_text() not in json.dumps(result)
                        assert call("windows","update-status",{"session":sessions["android"]})[0]==403
                        assert call("windows","update-status",{"session":sessions["windows"]},proof=proofs["android"])[0]==403
                        assert call("windows","update-status",{"session":sessions["windows"]},target_event=uid())[0]==403
                        assert call("windows","update-status",{"session":sessions["windows"],"origin":"https://example.invalid"})[0]==400
                        assert call("browser","update-status",{"session":sessions["windows"]})[0]==404
                        def native_read(client,expect):
                            args=[origin,str(cert),org,event,uid(),meta["proof_files"][client],"update-status-arm313" if arm else "update-status"]
                            if client=="windows":command=[str(next((root/"windows").iterdir())),*args]
                            else:command=["java","-cp",str(next((root/"android").glob("*.jar"))),"lfc.owner.android.PortableMain",*args]
                            result=subprocess.run(command,capture_output=True,text=True,timeout=15)
                            assert result.returncode==expect,(result.stdout,result.stderr)
                            if expect==0:assert "update status passed" in result.stdout
                            else:assert "Committed sequence" not in result.stdout
                        if native:
                            for client in proofs:native_read(client,0)
                        # An unreachable provider cannot return a cached current release.
                        host.terminate();assert host.wait(timeout=12)==0
                        assert call("windows","update-status",{"session":sessions["windows"]})==(503,{"code":"UNAVAILABLE"})
                        if native:
                            for client in proofs:native_read(client,2)
                    finally:
                        owner.terminate();assert owner.wait(timeout=8)==0
            finally:
                if host.poll() is None:host.terminate();host.wait(timeout=12)
    print("Actual Foundation signed cohort update status, two exclusive native owner sessions, exact scope, no stale or private data, outage denial passed.")
if __name__=="__main__":run(Path(sys.argv[1]).absolute(),Path(sys.argv[2]).absolute(),native="--native" in sys.argv[3:],arm="--arm313" in sys.argv[3:])
