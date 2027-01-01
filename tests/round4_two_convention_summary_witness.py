"""Two real disposable conventions in shared TEST stores, separate Master scopes.
No production identities, live payments, target changes or native release build.
"""
from contextlib import ExitStack
from datetime import datetime,timezone
from pathlib import Path
from threading import Thread
from time import time
import json,select,shutil,ssl,subprocess,sys,tempfile,urllib.request,urllib.error

from round4_current_summary_cohort_witness import verify_inputs

ROOT=Path(__file__).resolve().parents[1]
STAFF_TREE="586e125a917ee71608a6352c425d30796b724893"
REG_TREE="e13cfda3201fb169ce496f080582af7abed1572d"


def main(candidate,staff,reg,cpp,java,*,staff_tree=STAFF_TREE,reg_tree=REG_TREE,finance_integrity=False,operational_integrity=False):
    verify_inputs(staff,reg,staff_tree,reg_tree)
    sys.path[:0]=[str(staff/"src"),str(reg/"src"),str(ROOT/"src")]
    from lfc_owner.bootstrap import verified_foundation
    with verified_foundation(candidate),tempfile.TemporaryDirectory(prefix="lfc-two-conventions-") as tmp,ExitStack() as stack:
        from lfc_foundation.config import Config
        from lfc_foundation.data import LocalStore,StoreConfig
        from lfc_foundation.identity import TrustPolicy,SyntheticAuthority,SubjectBinding
        from lfc_foundation.permissions import Grant,OwnerSummaryAuthority
        from lfc_foundation.security import SecretValue,TlsClientPolicy,TlsServerPolicy
        from lfc_foundation.values import new_id,format_timestamp
        from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
        from staff_system.domain import StaffRepository,EventScope as StaffScope,migrate as staff_migrate
        from staff_system.identity import seed_test_operator,StaffAuthority
        from staff_system.identity.directory import ADMIN_ACTIONS
        from staff_system.operations.shifts import Shifts
        from staff_system.integration import EventReferenceProvider,ServiceDirectory,ReferenceServer
        from staff_system.summary import OwnerSummaryProvider as StaffSummary,OwnerSummaryServer as StaffServer
        from reg_system.domain import RegRepository,EventScope,migrate as reg_migrate
        from reg_system.integration import StaffEventClient
        from reg_system.catalog import CatalogAdmin,CatalogStaffDirectory,CatalogSales
        from reg_system.identity import AttendeeAuthority
        from reg_system.orders import Orders
        from reg_system.payments import SyntheticRail,Settlement,Checkout
        from reg_system.summary import OwnerSummaryProvider as RegSummary,OwnerSummaryServer as RegServer

        root=Path(tmp);sr=root/"staff";rr=root/"reg";cfg=Config(profile="test")
        org,venue=new_id(),new_id();events=[new_id(),new_id()];conventions=[new_id(),new_id()]
        cert,key=root/"cert.pem",root/"key.pem"
        subprocess.run(["openssl","req","-x509","-newkey","rsa:2048","-sha256","-nodes","-keyout",str(key),"-out",str(cert),"-days","1","-subj","/CN=lfc-two-conventions","-addext","subjectAltName=IP:127.0.0.1","-addext","basicConstraints=critical,CA:TRUE"],check=True,capture_output=True,timeout=20);key.chmod(0o600)
        tls=TlsServerPolicy(cert,key);client_tls=TlsClientPolicy(ca_file=cert)
        def serve(server):
            stack.enter_context(server);thread=Thread(target=server.serve_forever,daemon=True);thread.start()
            def stop():server.shutdown();thread.join(5)
            stack.callback(stop)
            return f"https://127.0.0.1:{server.server_port}"
        def stamped():return format_timestamp(datetime.fromtimestamp(int(time()),timezone.utc))
        def expiry():return int(time())+240
        st=TrustPolicy("https://staff.synthetic.invalid","lfc-staff-api","staff",staff_acr="urn:lfc:test:mfa")
        si=SyntheticAuthority(cfg,st)
        staff_ids=[];first_staff=[]
        with LocalStore(StoreConfig(sr,"LFC-Staff-System","test")) as store:
            staff_migrate(store);repo=StaffRepository(store);repo.create_organization(org,"Synthetic organization");repo.create_venue(org,venue,"Synthetic venue")
            for index,(event,convention) in enumerate(zip(events,conventions,strict=True)):
                repo.create_convention(org,convention,"Synthetic convention "+str(index))
                scope=StaffScope(org,event);repo.create_edition(scope,convention,venue,"Synthetic edition "+str(index),"2027-01-01T00:00:00.000Z","2027-01-02T00:00:00.000Z")
                assert repo.transition(scope,0,"published")=="updated"
                members=[];tokens=[]
                for _ in range(index+1):
                    subj,actor=new_id(),new_id();members.append(seed_test_operator(store,st,scope,subj,actor,expiry()));staff_ids.append(actor)
                    tokens.append(si.issue(subj," ".join(ADMIN_ACTIONS)).access)
                dept=new_id();repo.create_department(scope,dept,"Synthetic operations")
                shifts=Shifts(StaffAuthority(store,st,si))
                for n,member in enumerate(members):
                    shift=new_id()
                    assert shifts.create(tokens[0],scope,shift,dept,"Synthetic shift "+str(n),f"2027-01-01T{9+n:02d}:00:00.000Z",f"2027-01-01T{10+n:02d}:00:00.000Z",2)=="created"
                    assert shifts.assign(tokens[0],scope,shift,member)=="assigned"
                    if index==0:first_staff.append((member,shift))

        ref_trust=TrustPolicy("https://reference.synthetic.invalid","lfc-staff-api","service")
        ref_issuer=SyntheticAuthority(cfg,ref_trust);subject,actor=new_id(),new_id()
        token=ref_issuer.issue(subject,"staff.event.reference").access
        reference=EventReferenceProvider(sr,ref_trust,ref_issuer,ServiceDirectory(ref_trust.issuer,subject,actor),
            tuple(Grant(actor,"service",org,e,"staff.event.reference","allow",expiry()) for e in events),profile="test")
        ref_client=StaffEventClient(serve(ReferenceServer(reference,tls,profile="test")),lambda:SecretValue(token.encode()),client_tls,profile="test")
        private=Ed25519PrivateKey.generate();public=private.public_key().public_bytes_raw()
        rail=SyntheticRail(root/"rail",SecretValue(private.private_bytes_raw()),profile="test")
        private_ids=list(staff_ids);tiers=[];first_orders=[]
        rt=TrustPolicy("https://staff.synthetic.invalid","lfc-reg-api","staff",staff_acr="urn:lfc:test:mfa")
        ri=SyntheticAuthority(cfg,rt)
        at=TrustPolicy("https://attendee.synthetic.invalid","lfc-reg-api","attendee");ai=SyntheticAuthority(cfg,at)
        class Att:
            def inspect(self,proof):
                claims=ai.inspect(proof);claims["lfc_account_verified"]=True;return claims
        # Distinct values make contamination observable. One attendee account
        # participates in both conventions; the second includes another buyer.
        shared_access=ai.issue(new_id(),"reg.attendee.read-self reg.order.read-self").access
        with LocalStore(StoreConfig(rr,"LFC-Reg-System","test")) as store:
            reg_migrate(store);repo=RegRepository(store)
            auth=AttendeeAuthority(store,at,Att());shared_actor=auth.onboard(shared_access)
            for index,event in enumerate(events):
                scope=EventScope(org,event);repo.refresh_event(scope,ref_client,stamped())
                subj,actor=new_id(),new_id();staff_token=ri.issue(subj,"reg.catalog.manage").access
                admin=CatalogAdmin(store,rt,ri,CatalogStaffDirectory(rt.issuer,subj,actor),(Grant(actor,"staff",org,event,"reg.catalog.manage","allow",expiry()),))
                pool,tier=new_id(),new_id();tiers.append(tier);price=1001 if index==0 else 2701
                admin.pool(staff_token,scope,pool,"Synthetic pool",3)
                admin.tier(staff_token,scope,tier,pool,"Synthetic tier",price,"2020-01-01T00:00:00.000Z","2035-01-01T00:00:00.000Z","verified-attendee")
                admin.fee_policy(staff_token,scope,1,0,0)
                sales=CatalogSales(store,auth,ref_client);orders=Orders(store,auth,ref_client)
                for n in range(index+1):
                    access=shared_access if n==0 else ai.issue(new_id(),"reg.attendee.read-self reg.order.read-self").access
                    buyer=shared_actor if n==0 else auth.onboard(access)
                    session=auth.open_session(access,"website-attendee");attendee,hold,cart,order,payment=(new_id() for _ in range(5))
                    private_ids.extend((buyer,attendee,order,payment))
                    if index==0:first_orders.append(order)
                    assert repo.create_profile(scope,attendee,buyer,"Synthetic private buyer","2028-01-01T00:00:00.000Z",stamped())=="created"
                    assert sales.reserve(session.secret,access,session.client,scope,hold,tier,1)["status"]=="held"
                    assert orders.create_cart(session.secret,access,session.client,scope,cart)=="created"
                    assert orders.add(session.secret,access,session.client,scope,cart,hold)=="added"
                    assert orders.checkout(session.secret,access,session.client,scope,cart,order)["state"]=="pending"
                    checkout=Checkout(store,auth,Settlement(store,public,profile="test"),rail,ref_client)
                    assert checkout.pay(session.secret,access,session.client,scope,order,payment)["state"]=="captured"
        def summary_auth(provider,audience,action):
            trust=TrustPolicy("https://summary.synthetic.invalid",audience,"service")
            issuer=SyntheticAuthority(cfg,trust);subjects=[new_id(),new_id()];actors=[new_id(),new_id()]
            mapping=dict(zip(subjects,actors,strict=True))
            class Directory:
                def resolve(self,iss,subject):
                    return SubjectBinding(mapping[subject],"service",True) if iss==trust.issuer and subject in mapping else None
            proof=[issuer.issue(s,action).access for s in subjects]
            grants=tuple(Grant(a,"service",org,e,action,"allow",expiry()) for a,e in zip(actors,events,strict=True))
            return OwnerSummaryAuthority(cfg,provider,trust,issuer,Directory(),grants),proof
        sa,sp=summary_auth("LFC-Staff-System","lfc-staff-owner-summary-api","staff.owner-summary.read")
        ra,rp=summary_auth("LFC-Reg-System","lfc-reg-owner-summary-api","reg.owner-summary.read")
        so=serve(StaffServer(StaffSummary(sr,sa,profile="test"),tls,profile="test"))
        ro=serve(RegServer(RegSummary(rr,ra,rail,public,profile="test"),tls,profile="test"))
        opener=urllib.request.build_opener(urllib.request.ProxyHandler({}),urllib.request.HTTPSHandler(context=ssl.create_default_context(cafile=str(cert))))
        def request(url,proof,body=None):
            headers={"Authorization":"Bearer "+proof}
            if body is not None:headers["Content-Type"]="application/json"
            req=urllib.request.Request(url,data=json.dumps(body,sort_keys=True,separators=(",",":")).encode() if body is not None else None,headers=headers)
            try:
                with opener.open(req,timeout=6) as response:return response.status,json.load(response)
            except urllib.error.HTTPError as exc:return exc.code,json.load(exc)
        for origin,proofs in ((so,sp),(ro,rp)):
            for index,event in enumerate(events):
                url=f"{origin}/internal/owner-summary/v1/orgs/{org}/events/{event}"
                assert request(url,proofs[1-index])[0]==403
                assert request(url,proofs[index])[0]==200
        print("PASS each owning provider denies the other convention's independent service proof",flush=True)
        # Run two actual owner fixtures against the same owning providers,
        # with separately scoped configurations and isolated proof directories.
        subprocess.run([sys.executable,str(ROOT/"scripts/build.py"),"--output-dir",str(root/"bin")],check=True,timeout=20)
        package=next((root/"bin").glob("*.pyz"))
        owners=[]
        for index,event in enumerate(events):
            local=root/("owner-"+str(index));local.mkdir(mode=0o700);shutil.copyfile(cert,local/"cert.pem")
            for name,p in (("staff.txt",sp[index]),("reg.txt",rp[index])):
                path=local/name;path.write_text(p);path.chmod(0o600)
            conf=local/"summary.json";conf.write_text(json.dumps({"org_id":org,"event_id":event,"ca_file":"cert.pem","staff_origin":so,"reg_origin":ro,"staff_proof":"staff.txt","reg_proof":"reg.txt"}));conf.chmod(0o600)
            config=local/"owner.json";config.write_text('{"schema_version":1,"profile":"test","log_level":"INFO"}')
            proc=stack.enter_context(subprocess.Popen([sys.executable,str(package),"--foundation-candidate",str(candidate),"--config",str(config),"--test-tls-cert",str(cert),"--test-tls-key",str(key),"--test-summary-config",str(conf),"owner-fixture"],stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,cwd=local))
            def stop_owner(p=proc):
                if p.poll() is None:p.terminate();assert p.wait(timeout=10)==0
            stack.callback(stop_owner)
            assert select.select([proc.stdout],[],[],10)[0];line=proc.stdout.readline()
            if not line:raise RuntimeError("Owner fixture startup failed")
            info=json.loads(line);assert (info["org_id"],info["event_id"])==(org,event)
            proofs={c:Path(p).read_text() for c,p in info["proof_files"].items()}
            owners.append((f"https://127.0.0.1:{info['port']}",proofs,{c:new_id() for c in proofs},{}))
        def call(index,client,cmd,body=None,*,event=None,proof=None):
            origin,proofs,devices,_=owners[index]
            target=events[index] if event is None else event
            return request(f"{origin}/owner/v1/{client}/orgs/{org}/events/{target}/devices/{devices[client]}/{cmd}",proof or proofs[client],body or {})
        for index,(_,proofs,_,sessions) in enumerate(owners):
            for client in proofs:
                assert call(index,client,"enroll")[0]==200
                code,data=call(index,client,"session-open");assert code==200;sessions[client]=data["session"]
        def observe(index,client,expected_state,rev,*,extra_confirmed=0,pending=0,mismatch=0,pending_payment=0,assigned=None,active=None):
            sessions=owners[index][3]
            code,report=call(index,client,"summary-status",{"session":sessions[client]})
            assert code==200 and report["status"]=="ready" and report["reference_aligned"] is True
            assert (report["org_id"],report["event_id"])==(org,events[index])
            staffing=report["providers"]["LFC-Staff-System"]["data"];registration=report["providers"]["LFC-Reg-System"]["data"]
            assert staffing["event_id"]==registration["event_id"]==events[index]
            assert staffing["event_state"]==registration["reference_state"]==expected_state
            assert staffing["event_revision"]==registration["reference_revision"]==rev
            assigned=index+1 if assigned is None else assigned
            active=index+1 if active is None else active
            assert staffing["shift_count"]==index+1
            assert staffing["active_staff"]==active and staffing["shift_assignments"]==assigned
            assert registration["attendee_count"]==index+1
            assert registration["confirmed_orders"]==index+1+extra_confirmed and registration["pending_orders"]==pending
            captured=1001 if index==0 else 5402
            assert registration["finance"]["captured_minor"]==registration["finance"]["net_minor"]==captured
            assert registration["finance"]["pending_count"]==pending_payment
            reconciled=(mismatch==0 and pending_payment==0)
            assert registration["finance"]["mismatch_count"]==mismatch and registration["finance"]["reconciled"] is reconciled
            raw=json.dumps(report)
            assert all(x not in raw for x in private_ids+sp+rp+[events[1-index]])
            view=root/"summary-view.json";view.write_text(raw)
            for command in ([str(cpp)],["java","-cp",str(java),"lfc.owner.android.api.Round4SummaryViewTest"]):
                rendered=subprocess.run([*command,str(view)],check=True,capture_output=True,text=True,timeout=10).stdout
                assert f"Active staff: {active}" in rendered and f"Orders confirmed / pending: {index+1+extra_confirmed} / {pending}" in rendered
                assert (f"assigned {assigned}" in rendered or f"assigned: {assigned}" in rendered)
                assert f"Pending payments / refunds: {pending_payment} / 0" in rendered
                assert f"Captured: USD {captured//100}.{captured%100:02d}" in rendered and ("Reconciled: yes" if reconciled else "Reconciled: not yet") in rendered
                assert f"Ledger mismatches: {mismatch}" in rendered
                assert ("USD 54.02" if index==0 else "USD 10.01") not in rendered
            return report
        for index,(_,proofs,_,sessions) in enumerate(owners):
            for client in proofs:
                observe(index,client,"published",1)
                assert call(index,client,"summary-status",{"session":sessions[client]},event=events[1-index])[0]==403
                assert call(index,client,"summary-status",{"session":owners[1-index][3][client]},proof=owners[1-index][1][client])[0]==403
        print("PASS both Master fixtures and renderers retain independent convention staff/orders/totals; cross-event proof/session denied",flush=True)
        if finance_integrity:
            # Deliberate inconsistency in disposable TEST data only; no
            # production payment or order manipulation. Both real owning
            # HTTPS reports and portable native views must keep scopes apart.
            def both_views(**expected):
                for index,(_,proofs,_,_) in enumerate(owners):
                    for client in proofs:
                        observe(index,client,"published",1,**(expected if index==0 else {}))
            with LocalStore(StoreConfig(rr,"LFC-Reg-System","test")) as store:
                with store.transaction() as db:
                    db.execute("UPDATE reg_orders SET total_minor=total_minor+1,fee_minor=fee_minor+1 WHERE id=?",(first_orders[0],))
            both_views(mismatch=1)
            print("PASS signed settlement with changed owning amount visibly unreconciled in both Master views; other convention unchanged",flush=True)
            with LocalStore(StoreConfig(rr,"LFC-Reg-System","test")) as store:
                with store.transaction() as db:
                    db.execute("UPDATE reg_orders SET total_minor=total_minor-1,fee_minor=fee_minor-1 WHERE id=?",(first_orders[0],))
                scope=EventScope(org,events[0]);auth=AttendeeAuthority(store,at,Att())
                session=auth.open_session(shared_access,"website-attendee")
                sales=CatalogSales(store,auth,ref_client);orders=Orders(store,auth,ref_client)
                hold,cart,unpaid=new_id(),new_id(),new_id();private_ids.append(unpaid)
                assert sales.reserve(session.secret,shared_access,session.client,scope,hold,tiers[0],1)["status"]=="held"
                assert orders.create_cart(session.secret,shared_access,session.client,scope,cart)=="created"
                assert orders.add(session.secret,shared_access,session.client,scope,cart,hold)=="added"
                assert orders.checkout(session.secret,shared_access,session.client,scope,cart,unpaid)["state"]=="pending"
                both_views(pending=1)
                with store.transaction() as db:
                    db.execute("UPDATE reg_orders SET state='confirmed' WHERE id=?",(unpaid,))
                both_views(extra_confirmed=1,mismatch=1)
                with store.transaction() as db:
                    db.execute("UPDATE reg_orders SET state='pending' WHERE id=?",(unpaid,))
                assert orders.cancel_pending(session.secret,shared_access,session.client,scope,unpaid)=="cancelled"
            both_views()
            print("PASS missing payment on billable confirmation visibly unreconciled; legitimate pending and restored state remain distinct; other convention unchanged",flush=True)
        final_expected={}
        if operational_integrity:
            # Actual owning Staff and Reg workflows. Advance only disposable
            # order deadlines to exercise expiry without five minutes of sleep.
            from staff_system.operations.attendance import Attendance
            original,shift=first_staff[0]
            with LocalStore(StoreConfig(sr,"LFC-Staff-System","test")) as store:
                scope=StaffScope(org,events[0]);subject,actor=new_id(),new_id()
                substitute=seed_test_operator(store,st,scope,subject,actor,expiry())
                private_ids.extend((actor,substitute,original))
                proof=si.issue(subject," ".join(ADMIN_ACTIONS)).access
                authority=StaffAuthority(store,st,si)
                assert authority.offboard(proof,scope,original)=="offboarded"
                assert Attendance(authority).roster(proof,scope,shift)["personnel"]==[]
            def views(**expected):
                for index,(_,proofs,_,_) in enumerate(owners):
                    for client in proofs:observe(index,client,"published",1,**(expected if index==0 else {}))
            views(assigned=0)
            with LocalStore(StoreConfig(sr,"LFC-Staff-System","test")) as store:
                authority=StaffAuthority(store,st,si)
                assert Shifts(authority).assign(proof,scope,shift,substitute)=="assigned"
                assert [p["membership_id"] for p in Attendance(authority).roster(proof,scope,shift)["personnel"]]==[substitute]
                assert store.connection.execute("SELECT count(*) FROM staff_shift_assignments WHERE org_id=? AND edition_id=?",(org,events[0])).fetchone()==(2,)
            views()
            print("PASS current assignments follow owning offboard/replacement across both Master views; history and other convention retained",flush=True)
            with LocalStore(StoreConfig(rr,"LFC-Reg-System","test")) as store:
                scope=EventScope(org,events[0]);auth=AttendeeAuthority(store,at,Att())
                session=auth.open_session(shared_access,"website-attendee")
                sales=CatalogSales(store,auth,ref_client);orders=Orders(store,auth,ref_client)
                pending_orders=[]
                for _ in range(2):
                    hold,cart,order=new_id(),new_id(),new_id();private_ids.extend((hold,cart,order))
                    assert sales.reserve(session.secret,shared_access,session.client,scope,hold,tiers[0],1)["status"]=="held"
                    assert orders.create_cart(session.secret,shared_access,session.client,scope,cart)=="created"
                    assert orders.add(session.secret,shared_access,session.client,scope,cart,hold)=="added"
                    assert orders.checkout(session.secret,shared_access,session.client,scope,cart,order)["state"]=="pending"
                    pending_orders.append(order)
                payment=new_id();private_ids.append(payment)
                checkout=Checkout(store,auth,Settlement(store,public,profile="test"),rail,ref_client)
                assert checkout.pay(session.secret,shared_access,session.client,scope,pending_orders[1],payment,fault="before")["state"]=="pending"
                assert sales.public_catalog(scope)[0]["remaining"]==0
                views(pending=2,pending_payment=1)
                with store.transaction() as db:
                    for order in pending_orders:db.execute("UPDATE reg_orders SET expires_at=? WHERE id=?",(stamped(),order))
                history=orders.history(session.secret,shared_access,session.client,scope)["orders"]
                states={r["order_id"]:r["state"] for r in history}
                assert states[pending_orders[0]]=="expired" and states[pending_orders[1]]=="pending"
                assert sales.public_catalog(scope)[0]["remaining"]==1
                assert store.connection.execute("SELECT count(*) FROM reg_orders WHERE org_id=? AND event_id=? AND state='pending'",(org,events[0])).fetchone()==(2,)
            final_expected={"pending":1,"pending_payment":1}
            views(**final_expected)
            print("PASS expired unpaid order no longer pending; unresolved payment remains visible and other convention unaffected",flush=True)
        with LocalStore(StoreConfig(sr,"LFC-Staff-System","test")) as store:assert StaffRepository(store).transition(StaffScope(org,events[0]),1,"closed")=="updated"
        with LocalStore(StoreConfig(rr,"LFC-Reg-System","test")) as store:assert RegRepository(store).refresh_event(EventScope(org,events[0]),ref_client,stamped())=="refreshed"
        for index,(_,proofs,_,_) in enumerate(owners):
            for client in proofs:observe(index,client,"closed" if index==0 else "published",2 if index==0 else 1,**(final_expected if index==0 else {}))
        print("PASS closing one convention preserves its own historical totals and leaves the other event published",flush=True)


if __name__=="__main__":
    if len(sys.argv)!=6:raise SystemExit("Usage: witness SIGNED_FOUNDATION EXACT_STAFF EXACT_REG CPP JAVA_CLASSES")
    main(*(Path(p).resolve(strict=True) for p in sys.argv[1:]))
