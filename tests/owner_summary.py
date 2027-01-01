"""Actual independent Staff+Reg exact artifacts and packaged native owner aggregate TLS."""
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from zipfile import ZipFile
from threading import Thread
from datetime import datetime,timezone
from time import time
import json,os,select,ssl,subprocess,sys,tempfile,urllib.request,urllib.error

ROOT=Path(__file__).resolve().parents[1]
sys.path.insert(0,str(ROOT/"src"))
from lfc_owner.bootstrap import verified_foundation

def run(candidate,staff_package,reg_package,native=False,renderers=None,*,source_only=False,closure_reconciliation=False):
    pinroot=ROOT/"src/lfc_owner/summary";pins=json.loads((pinroot/"provider-pins.json").read_text())
    for name,package,module in (("LFC-Staff-System",staff_package,"staff_system"),("LFC-Reg-System",reg_package,"reg_system")):
        pin=pins[name];assert sha256(package.read_bytes()).hexdigest()==pin["artifact_sha256"]
        with ZipFile(package) as z:assert z.read(module+"/summary/owner-summary-v1.json")== (pinroot/pin["contract"]).read_bytes()
    return run_suite(candidate,staff_package,reg_package,native=native,renderers=renderers,source_only=source_only,closure_reconciliation=closure_reconciliation)


def run_suite(candidate,staff_input,reg_input,*,native=False,renderers=None,closure_reconciliation=False,source_only=False):
    # Historical package admission remains exclusively in run(). A separately
    # verified current-source witness may use this disposable fixture directly;
    # the fixture never changes the production/runtime provider pins.
    for source in (staff_input,reg_input):
        sys.path.insert(0,str(source))
    with verified_foundation(candidate),tempfile.TemporaryDirectory(prefix="lfc-owner-summary-") as temp,ExitStack() as cleanup:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority,SubjectBinding
        from lfc_foundation.permissions import OwnerSummaryAuthority,Grant
        from lfc_foundation.security import TlsServerPolicy,TlsClientPolicy,SecretValue
        from lfc_foundation.values import new_id,format_timestamp
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from staff_system.domain import StaffRepository,EventScope as StaffScope,migrate as staff_migrate
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from staff_system.summary import OwnerSummaryProvider as StaffSummary,OwnerSummaryServer as StaffServer
        from reg_system.domain import RegRepository,EventScope,migrate as reg_migrate
        from reg_system.integration import StaffEventClient
        from reg_system.identity import AttendeeAuthority
        from reg_system.catalog import CatalogAdmin,CatalogStaffDirectory,CatalogSales
        from reg_system.orders import Orders
        from reg_system.payments import SyntheticRail,Settlement,Checkout
        from reg_system.summary import OwnerSummaryProvider as RegSummary,OwnerSummaryServer as RegServer
        root=Path(temp);staff_root=root/"staff";reg_root=root/"reg";config=Config(profile="test")
        org,con,venue,event,other,subject,actor=(new_id() for _ in range(7));scope=EventScope(org,event)
        with LocalStore(StoreConfig(staff_root,"LFC-Staff-System","test")) as store:
            staff_migrate(store);repo=StaffRepository(store)
            repo.create_organization(org,"Synthetic private org");repo.create_convention(org,con,"Synthetic convention");repo.create_venue(org,venue,"Synthetic venue")
            for e in (event,other):
                repo.create_edition(StaffScope(org,e),con,venue,"Synthetic event","2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                repo.transition(StaffScope(org,e),0,"published")
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-owner-summary","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        tls=TlsServerPolicy(cert,key);client_tls=TlsClientPolicy(ca_file=cert)
        def start(server):
            cleanup.enter_context(server);th=Thread(target=server.serve_forever,daemon=True);th.start()
            def close():server.shutdown();th.join(3)
            cleanup.callback(close);return f"https://127.0.0.1:{server.server_port}"
        ref_trust=TrustPolicy("https://reference.synthetic.invalid","lfc-staff-api","service")
        ref_issuer=SyntheticAuthority(config,ref_trust);ref_token=ref_issuer.issue(subject,"staff.event.reference").access
        ref=EventReferenceProvider(staff_root,ref_trust,ref_issuer,ServiceDirectory(ref_trust.issuer,subject,actor),(Grant(actor,"service",org,event,"staff.event.reference","allow",int(time())+180),),profile="test")
        ref_client=StaffEventClient(start(ReferenceServer(ref,tls,profile="test")),lambda:SecretValue(ref_token.encode()),client_tls,profile="test")
        private=Ed25519PrivateKey.generate();public=private.public_key().public_bytes_raw();rail=SyntheticRail(root/"rail",SecretValue(private.private_bytes_raw()),profile="test")
        def stamped():return format_timestamp(datetime.fromtimestamp(int(time()),timezone.utc))
        # Create actual synthetic paid registration via owning domain commands, not a fabricated finance summary.
        with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as store:
            reg_migrate(store);repo=RegRepository(store);repo.refresh_event(scope,ref_client,stamped())
            staff_trust=TrustPolicy("https://staff.synthetic.invalid","lfc-reg-api","staff",staff_acr="urn:lfc:test:mfa")
            staff_issuer=SyntheticAuthority(config,staff_trust);s,a=new_id(),new_id();token=staff_issuer.issue(s,"reg.catalog.manage").access
            admin=CatalogAdmin(store,staff_trust,staff_issuer,CatalogStaffDirectory(staff_trust.issuer,s,a),(Grant(a,"staff",org,event,"reg.catalog.manage","allow",int(time())+180),),clock=time)
            att_trust=TrustPolicy("https://attendee.synthetic.invalid","lfc-reg-api","attendee")
            att_issuer=SyntheticAuthority(config,att_trust)
            class Att:
                def inspect(self,token):
                    claims=att_issuer.inspect(token);claims["lfc_account_verified"]=True;return claims
            auth=AttendeeAuthority(store,att_trust,Att(),clock=time)
            access=att_issuer.issue(new_id(),"reg.attendee.read-self reg.order.read-self").access
            attendee=auth.onboard(access);session=auth.open_session(access,"website-attendee")
            repo.create_profile(scope,new_id(),attendee,"Synthetic private attendee","2028-01-01T00:00:00.000Z",stamped())
            pool,tier,hold,cart,order,payment=(new_id() for _ in range(6))
            admin.pool(token,scope,pool,"Synthetic pool",3);admin.tier(token,scope,tier,pool,"Synthetic tier",1001,"2020-01-01T00:00:00.000Z","2035-01-01T00:00:00.000Z","verified-attendee")
            admin.fee_policy(token,scope,1,0,0);sales=CatalogSales(store,auth,ref_client,clock=time);orders=Orders(store,auth,ref_client,clock=time)
            assert sales.reserve(session.secret,access,session.client,scope,hold,tier,1)["status"]=="held"
            assert orders.create_cart(session.secret,access,session.client,scope,cart)=="created"
            assert orders.add(session.secret,access,session.client,scope,cart,hold)=="added"
            assert orders.checkout(session.secret,access,session.client,scope,cart,order)["state"]=="pending"
            pay=Checkout(store,auth,Settlement(store,public,profile="test"),rail,ref_client,clock=time)
            assert pay.pay(session.secret,access,session.client,scope,order,payment)["state"]=="captured"
        def auth_for(provider,audience,action):
            trust=TrustPolicy("https://summary.synthetic.invalid",audience,"service")
            issuer=SyntheticAuthority(config,trust);s,a=new_id(),new_id();proof=issuer.issue(s,action).access
            return OwnerSummaryAuthority(config,provider,trust,issuer,ServiceDirectory(trust.issuer,s,a),(Grant(a,"service",org,event,action,"allow",int(time())+180),)),proof
        staff_auth,staff_token=auth_for("LFC-Staff-System","lfc-staff-owner-summary-api","staff.owner-summary.read")
        reg_auth,reg_token=auth_for("LFC-Reg-System","lfc-reg-owner-summary-api","reg.owner-summary.read")
        staff_server=StaffServer(StaffSummary(staff_root,staff_auth,profile="test"),tls,profile="test")
        reg_server=RegServer(RegSummary(reg_root,reg_auth,rail,public,profile="test"),tls,profile="test")
        staff_origin=start(staff_server);reg_origin=start(reg_server)
        for name,token in (("staff.txt",staff_token),("reg.txt",reg_token)):
            path=root/name;path.write_text(token);path.chmod(0o600)
        summary=root/"summary.json";summary.write_text(json.dumps({"org_id":org,"event_id":event,"ca_file":"cert.pem","staff_origin":staff_origin,"reg_origin":reg_origin,"staff_proof":"staff.txt","reg_proof":"reg.txt"}));summary.chmod(0o600)
        local=root/"owner.json";local.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
        if source_only:
            if native:raise ValueError("Source-only witness cannot build native clients")
            owner_command=[sys.executable,"-B","-m","lfc_owner"]
            owner_env={**os.environ,"PYTHONPATH":str(ROOT/"src"),"PYTHONDONTWRITEBYTECODE":"1"}
        else:
            subprocess.run([sys.executable,str(ROOT/"scripts/build.py"),"--output-dir",str(root/"bin")],check=True,timeout=20)
            owner_package=next((root/"bin").glob("*.pyz"))
            owner_command=[sys.executable,str(owner_package)]
            owner_env=None
        clients={}
        if native:
            for kind in ("windows","android"):
                dest=root/kind
                subprocess.run([sys.executable,str(ROOT/("scripts/build_"+kind+".py")),"--candidate",str(candidate),"--provider",str(owner_package),"--output-dir",str(dest),"--mode","portable"],check=True,timeout=120)
                clients[kind]=next(dest.iterdir())
        args=[*owner_command,"--foundation-candidate",str(candidate),"--config",str(local),"--test-tls-cert",str(cert),"--test-tls-key",str(key),"--test-summary-config",str(summary),"owner-fixture"]
        with subprocess.Popen(args,stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,cwd=root,env=owner_env) as proc:
            try:
                assert select.select([proc.stdout],[],[],10)[0]
                line=proc.stdout.readline()
                if not line:raise RuntimeError("Owner fixture startup failed")
                info=json.loads(line);assert (info["org_id"],info["event_id"])==(org,event)
                opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
                proofs={c:Path(path).read_text() for c,path in info["proof_files"].items()};devices={c:new_id() for c in proofs}
                def call(c,cmd,body=None,e=event):
                    url=f"https://127.0.0.1:{info['port']}/owner/v1/{c}/orgs/{org}/events/{e}/devices/{devices[c]}/{cmd}"
                    req=urllib.request.Request(url,data=json.dumps(body or {},sort_keys=True,separators=(",",":")).encode(),headers={"Authorization":"Bearer "+proofs[c],"Content-Type":"application/json"})
                    try:
                        with opener.open(req,timeout=6) as r:return r.status,json.load(r)
                    except urllib.error.HTTPError as error:return error.code,json.load(error)
                sessions={}
                for c in proofs:
                    assert call(c,"enroll")[0]==200;sessions[c]=call(c,"session-open")[1]["session"]
                def read(c="windows"):return call(c,"summary-status",{"session":sessions[c]})
                def check_renderers(report,*phrases):
                    if renderers is None:return
                    path=root/"reviewed-summary.json";path.write_text(json.dumps(report))
                    commands=([str(renderers[0])],["java","-cp",str(renderers[1]),"lfc.owner.android.api.Round4SummaryViewTest"])
                    for command in commands:
                        result=subprocess.run([*command,str(path)],check=True,capture_output=True,text=True,timeout=10)
                        assert all(phrase in result.stdout for phrase in phrases)
                for c in proofs:
                    status,report=read(c);assert status==200 and report["status"]=="ready" and report["reference_aligned"],report
                    r=report["providers"]["LFC-Reg-System"]["data"];assert r["finance"]["captured_minor"]==1001 and r["finance"]["reconciled"] and r["confirmed_orders"]==1
                    raw=json.dumps(report);assert attendee not in raw and order not in raw and payment not in raw and staff_token not in raw and reg_token not in raw
                    check_renderers(report,"Sources available: 2 / 2","Event reference: aligned","Reconciled: yes","USD 10.01")
                def check_clients(mode):
                    if not native:return
                    for name,artifact in clients.items():
                        command=[str(artifact)] if name=="windows" else ["java","-cp",str(artifact),"lfc.owner.android.PortableMain"]
                        result=subprocess.run([*command,f"https://127.0.0.1:{info['port']}",str(cert),org,event,new_id(),info["proof_files"][name],mode],check=True,capture_output=True,text=True,timeout=25)
                        print(result.stdout.strip())
                check_clients("summary")
                assert call("android","summary-status",{"session":sessions["windows"]})[0]==403
                assert call("windows","summary-status",{"session":sessions["windows"]},e=other)[0]==403
                with LocalStore(StoreConfig(staff_root,"LFC-Staff-System","test")) as store:StaffRepository(store).transition(StaffScope(org,event),1,"closed")
                code,report=read();assert code==200 and report["status"]=="partial" and report["reference_aligned"] is False
                check_renderers(report,"Sources available: 2 / 2","Event reference: differs")
                if closure_reconciliation:
                    # Use the real owning event refresh and synthetic two-party
                    # settlement path. The Master only observes; it cannot issue refunds.
                    from reg_system.payments import Refunds
                    with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as store:
                        assert RegRepository(store).refresh_event(scope,ref_client,stamped())=="refreshed"
                    def observe_finance(refunded,net,pending,mismatches,reconciled):
                        for c in proofs:
                            code,report=read(c)
                            assert code==200 and report["status"]=="ready" and report["reference_aligned"] is True
                            staff,reg=(report["providers"][p]["data"] for p in ("LFC-Staff-System","LFC-Reg-System"))
                            assert staff["event_state"]==reg["reference_state"]=="closed"
                            assert staff["event_revision"]==reg["reference_revision"]==2
                            assert reg["confirmed_orders"]==1 and reg["pending_orders"]==0 and reg["attendee_count"]==1
                            f=reg["finance"]
                            assert (f["captured_minor"],f["refunded_minor"],f["net_minor"],f["pending_refund_count"],f["mismatch_count"],f["reconciled"])==(1001,refunded,net,pending,mismatches,reconciled)
                            raw=json.dumps(report)
                            assert all(value not in raw for value in (attendee,order,payment,staff_token,reg_token))
                            check_renderers(report,"Sources available: 2 / 2","Event reference: aligned","Captured: USD 10.01",
                                            f"Refunded: USD {refunded//100}.{refunded%100:02d}",f"Net: USD {net//100}.{net%100:02d}",
                                            f"Ledger mismatches: {mismatches}","Reconciled: "+("yes" if reconciled else "not yet"))
                    observe_finance(0,1001,0,0,True)
                    print("PASS closed event re-aligned, revenue and order continuity preserved on both portable Master renderers")
                    subjects=[new_id(),new_id()]; actors=[new_id(),new_id()]
                    directory_map=dict(zip(subjects,actors,strict=True))
                    class RefundDirectory:
                        def resolve(self,issuer,subject):
                            return SubjectBinding(directory_map[subject],"staff",True) if issuer==staff_trust.issuer and subject in directory_map else None
                    tokens=[staff_issuer.issue(s,"reg.refund.request reg.refund.execute").access for s in subjects]
                    grants=tuple(Grant(a,"staff",org,event,action,"allow",int(time())+180) for a in actors for action in ("reg.refund.request","reg.refund.execute"))
                    refund_id=new_id()
                    with LocalStore(StoreConfig(reg_root,"LFC-Reg-System","test")) as store:
                        refunds=Refunds(store,staff_trust,staff_issuer,RefundDirectory(),grants,Settlement(store,public,profile="test"),rail,clock=time)
                        assert refunds.request(tokens[0],scope,payment,refund_id,400)=="requested"
                        assert refunds.approve(tokens[0],scope,refund_id)=="denied"
                        assert refunds.approve(tokens[1],scope,refund_id)=="approved"
                        assert refunds.execute(tokens[0],scope,refund_id,fault="after")=="submitted"
                        observe_finance(0,1001,1,1,False)
                        print("PASS lost synthetic refund response remains pending and unreconciled in both displays")
                        assert refunds.execute(tokens[0],scope,refund_id)=="settled"
                        assert refunds.execute(tokens[0],scope,refund_id)=="settled"
                        assert store.connection.execute("SELECT count(*) FROM ledger_postings").fetchone()[0]==4
                    observe_finance(400,601,0,0,True)
                    print("PASS exact refund retry reconciles once; both Master displays observe final net")
                # Stop one actual upstream; no stale financial fallback.
                reg_server.shutdown();reg_server.server_close()
                code,report=read();assert code==200 and report["status"]=="partial" and report["reference_aligned"] is None and report["providers"]["LFC-Reg-System"]=={"status":"unavailable"}
                check_renderers(report,"Sources available: 1 / 2","Registration/finance unavailable; no cached figures.")
                check_clients("summary-partial")
                # Total upstream loss must not resurrect either earlier snapshot.
                staff_server.shutdown();staff_server.server_close()
                for c in proofs:
                    code,report=read(c)
                    assert code==200 and report["status"]=="unavailable" and report["reference_aligned"] is None
                    assert all(section=={"status":"unavailable"} for section in report["providers"].values())
                    check_renderers(report,"Sources available: 0 / 2","Staff operations unavailable; no cached figures.",
                                    "Registration/finance unavailable; no cached figures.","do not infer zeros or live service health.")
            finally:
                if proc.poll() is None:proc.terminate();assert proc.wait(timeout=10)==0
    print("Disposable "+("source" if source_only else "packaged")+" owner + exact Staff/Reg inputs over TLS: paid synthetic aggregate, native scope, version alignment, partial and total outage-without-stale, privacy passed.")

if __name__=="__main__":
    from argparse import ArgumentParser
    parser=ArgumentParser(description=__doc__)
    parser.add_argument("candidate",type=Path);parser.add_argument("staff",type=Path);parser.add_argument("registration",type=Path)
    parser.add_argument("--native",action="store_true")
    parser.add_argument("--renderers",nargs=2,type=Path,metavar=("CPP_PROBE","JAVA_CLASSES"))
    a=parser.parse_args()
    run(*(p.absolute() for p in (a.candidate,a.staff,a.registration)),native=a.native,
        renderers=tuple(p.absolute() for p in a.renderers) if a.renderers else None)
