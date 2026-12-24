package lfc.owner.android.api;

import java.io.IOException;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Objects;
import java.util.function.LongSupplier;

/** Native Android test client. No bearer reuse across staff/attendee/Windows lanes. */
public final class OwnerClient {
    private final OwnerPost transport;
    private final String org,event,device;
    private final LongSupplier clock;
    private String proof,session;
    private long expiry;
    private volatile Pending pending;
    private OwnerOperationJournal recovery;
    private Level0Choices.Selection level0Selection;
    private boolean recoveryRequired,recoveryReady=true;
    private static final class Pending {
        final String lane,operation,target,digest,actor,summary;
        volatile String state="previewed";final long beforeGeneration;
        Pending(String l,String o,String t,String d,String actor,String summary,long generation){lane=l;operation=o;target=t;digest=d;this.actor=actor;this.summary=summary;beforeGeneration=generation;}
        Pending(OwnerOperationJournal.Record row){this(row.lane,row.operation,row.target,row.digest,row.actor,row.summary,row.generation);state=row.state;}
        OwnerOperationJournal.Record record(String state)throws IOException{return new OwnerOperationJournal.Record(lane,operation,target,digest,actor,summary,beforeGeneration,state);}
    }
    public static final class PendingView {
        public final String operation,target,summary,state,lane;
        PendingView(Pending p){lane=p.lane;operation=p.operation;target=p.target;summary=p.summary;state=p.state;}
        public boolean canApprove(){return !lane.equals("bench-check")&&state.matches("previewed|approval-uncertain");}
        public boolean canExecute(){return lane.equals("bench-check")?state.matches("previewed|uncertain|completed|unknown"):state.matches("approved|uncertain|completed|failed|unknown");}
        public boolean blocksNew(){return state.matches("approved|approval-uncertain|uncertain|unknown");}
    }
    public PendingView pendingView(){Pending p=pending;return p==null?null:new PendingView(p);}
    public boolean recoveryAvailable(){return !recoveryRequired||recoveryReady;}
    public boolean canStartNew(){PendingView p=pendingView();return recoveryAvailable()&&(p==null||!p.blocksNew());}
    /** Native app requires local encrypted recovery for every approval/execute. */
    public void attachRecovery(OwnerOperationJournal journal){
        if(!active()||pending!=null)throw denied();
        recoveryRequired=true;recovery=journal;recoveryReady=false;
        if(journal==null)return;
        try{OwnerOperationJournal.Record stored=journal.read();if(stored!=null)pending=new Pending(stored);recoveryReady=true;}
        catch(IOException unavailable){/* Preserve unreadable recovery. Read-only owner access remains. */}
    }
    public OwnerClient(String origin,String org,String event,String device,String ca,String proof,LongSupplier clock)throws Exception{
        this.org=OwnerTransport.id(org);this.event=OwnerTransport.id(event);this.device=OwnerTransport.id(device);
        this.clock=Objects.requireNonNull(clock);this.proof=OwnerTransport.proof(proof);transport=new OwnerTransport(origin,org,event,device,ca);
    }
    public OwnerClient(OwnerBenchSession scope,java.util.function.BooleanSupplier valid,String proof)throws Exception{
        lfc.bench.BenchProfile p=scope.profile();this.org=p.org();this.event=p.event();this.device=p.device();
        this.clock=scope::clock;this.proof=OwnerTransport.proof(proof);
        transport=new OwnerTransport(p.origin("port_owner"),org,event,device,p.certificateBase64(),true,valid);
    }
    /** Registered IPv6 test device: no legacy bearer-only fallback. */
    public OwnerClient(BoundOwnerTransport bound,String proof,LongSupplier clock){
        this.org=bound.org();this.event=bound.event();this.device=bound.device();
        this.clock=Objects.requireNonNull(clock);this.proof=OwnerTransport.proof(proof);this.transport=bound;
    }
    private static IllegalArgumentException denied(){return new IllegalArgumentException("Owner scope or response denied");}
    private static Map<String,Object> fields(Object... pairs){
        Map<String,Object> out=new LinkedHashMap<>();for(int i=0;i<pairs.length;i+=2)out.put((String)pairs[i],pairs[i+1]);return out;
    }
    @SuppressWarnings("unchecked")
    private static Map<String,Object> object(Object value){if(!(value instanceof Map))throw denied();return (Map<String,Object>)value;}
    private static String text(Map<String,Object> row,String name){Object v=row.get(name);if(!(v instanceof String))throw denied();return (String)v;}
    private static long integer(Map<String,Object> row,String name){Object value=row.get(name);if(!(value instanceof Long))throw denied();return (Long)value;}
    private static boolean bool(Map<String,Object> row,String name){Object v=row.get(name);if(!(v instanceof Boolean))throw denied();return (Boolean)v;}
    private static String hash(String s){if(s==null||!s.matches("[a-f0-9]{64}"))throw denied();return s;}
    public boolean active(){try{return session!=null&&clock.getAsLong()<expiry;}catch(RuntimeException unavailable){return false;}}
    private Map<String,Object> call(String command,Map<String,Object> data,boolean scoped)throws IOException{
        if(scoped){if(!active())throw denied();data.put("session",session);}
        return transport.post(command,proof,data);
    }
    private Map<String,Object> call(String command,Map<String,Object> data)throws IOException{return call(command,data,true);}
    public Map<String,Object> enroll()throws IOException{Map<String,Object> r=call("enroll",fields(),false);if(!"enrolled".equals(text(r,"state")))throw denied();return r;}
    public Map<String,Object> open()throws IOException{
        session=null;pending=null;level0Selection=null;expiry=0;
        if(recoveryRequired)recoveryReady=false;
        Map<String,Object> row=call("session-open",fields(),false);
        session=text(row,"session");expiry=integer(row,"expires_at_epoch");
        if(session.length()!=43||!session.matches("[A-Za-z0-9_-]{43}")||expiry<=clock.getAsLong()||expiry>clock.getAsLong()+300){session=null;expiry=0;throw denied();}
        try{return status();}catch(IOException|RuntimeException e){session=null;expiry=0;throw e;}
    }
    public Map<String,Object> status()throws IOException{
        Map<String,Object> row=call("session-status",fields());long limit=integer(row,"expires_at_epoch");
        if(!"verified".equals(text(row,"state"))||!"android".equals(text(row,"client"))||!org.equals(text(row,"org_id"))||!event.equals(text(row,"event_id"))||
            !device.equals(text(row,"device_id"))||!bool(row,"owner_mfa")||bool(row,"owner_operations_enabled")||limit<=clock.getAsLong()||limit>expiry)throw denied();
        expiry=limit;return row;
    }
    public Map<String,Object> stepUp()throws IOException{Map<String,Object> r=call("step-up",fields());if(!"fresh".equals(text(r,"state"))||bool(r,"owner_operations_enabled"))throw denied();return r;}
    public boolean close(boolean revoke){
        boolean confirmed=false;
        try{if(active()){Map<String,Object> r=call(revoke?"revoke":"session-close",fields());confirmed=(revoke?"revoked":"closed").equals(text(r,"state"));}}
        catch(Exception ignored){}finally{proof=null;session=null;expiry=0;pending=null;level0Selection=null;}
        return confirmed;
    }
    public Map<String,Object> summaryStatus()throws IOException{
        Map<String,Object> row=call("summary-status",fields());String overall=text(row,"status");long sampled=integer(row,"sampled_at_epoch"),now=clock.getAsLong();
        if(sampled<now-30||sampled>now+5||!org.equals(text(row,"org_id"))||!event.equals(text(row,"event_id"))||!overall.matches("ready|partial|unavailable"))throw denied();
        Map<String,Object> providers=object(row.get("providers"));if(providers.size()!=2)throw denied();int count=0;
        for(String provider:new String[]{"LFC-Staff-System","LFC-Reg-System"}){
            Map<String,Object> section=object(providers.get(provider));String status=text(section,"status");
            if(status.equals("ready")){
                Map<String,Object> data=object(section.get("data"));
                if(section.size()!=2||!provider.equals(text(data,"provider"))||!org.equals(text(data,"org_id"))||!event.equals(text(data,"event_id")))throw denied();count++;
            }else if(!status.equals("unavailable")||section.size()!=1)throw denied();
        }
        Object aligned=row.get("reference_aligned");
        if(count==2){if(!(aligned instanceof Boolean)||!overall.equals((Boolean)aligned?"ready":"partial"))throw denied();}
        else if(aligned!=null||!overall.equals(count==1?"partial":"unavailable"))throw denied();
        return row;
    }
    public String updateStatus()throws IOException{return UpdateStatus.render(call("update-status",fields()),org,event,clock.getAsLong());}
    public Map<String,Object> targets()throws IOException{return call("targets-list",fields());}
    public Map<String,Object> targetStatus(String target)throws IOException{
        Map<String,Object> row=call("target-status",fields("target_id",OwnerTransport.id(target)));
        if(!target.equals(text(row,"target_id")))throw denied();return row;
    }
    public Map<String,Object> serverDiagnostics(String target)throws IOException{return call("server-diagnostics",fields("target_id",OwnerTransport.id(target)));}
    public String registeredUpdateReports()throws IOException{
        if(!registeredMode())throw new IOException("Registered TEST mode required.");
        return ReportView.render(call("update-status",fields("report_view","recent-outcomes","target_id",event)),event,clock.getAsLong());
    }
    public String registeredStoreInventory()throws IOException{
        if(!registeredMode())throw new IOException("Registered TEST mode required.");
        return StoreInventoryView.render(call("db-status",fields("inventory_view","owning-stores","target_id",event)),event,clock.getAsLong());
    }
    public String registeredHostDiagnostics()throws IOException{
        if(!registeredMode())throw new IOException("Registered TEST mode required.");
        return HostSample.renderRegistered(serverDiagnostics(event),org,event,clock.getAsLong());
    }
    public String serverDiagnosticsDisplay(String target)throws IOException{return HostSample.render(serverDiagnostics(target),org,event,target,clock.getAsLong());}
    public Map<String,Object> serverConfig(String target,long interval,long timeout)throws IOException{
        if(interval<50||interval>500||timeout<500||timeout<interval*4||timeout>5000)throw denied();
        return call("server-config-preview",fields("target_id",OwnerTransport.id(target),"proposed",fields("heartbeat_interval_ms",interval,"health_timeout_ms",timeout)));
    }
    public Map<String,Object> applicationStatus(String target)throws IOException{return call("app-status",fields("target_id",OwnerTransport.id(target)));}
    public Map<String,Object> databaseStatus(String target)throws IOException{return call("db-status",fields("target_id",OwnerTransport.id(target)));}
    private Map<String,Object> preview(String lane,String op,String target,Map<String,Object> data)throws IOException{
        OwnerTransport.id(op);OwnerTransport.id(target);
        if(!canStartNew())throw denied();
        if(recoveryRequired&&pending!=null&&pending.state.matches("completed|failed"))recovery.settled(pending.record(pending.state));
        pending=null;data.put("operation_id",op);data.put("target_id",target);
        Map<String,Object> row=call(lane+"-preview",data);String digest=hash(text(row,"digest"));
        if(!"previewed".equals(text(row,"state"))||!op.equals(text(row,"operation_id"))||!target.equals(text(row,"target_id"))||
            !scope(row)||integer(row,"expires_at_epoch")<=clock.getAsLong())throw denied();
        if(lane.equals("server")&&!Objects.equals(row.get("action"),data.get("action")))throw denied();
        if(lane.equals("app")&&(!Objects.equals(row.get("candidate_sha256"),data.get("candidate_sha256"))||
            !Objects.equals(object(row.get("candidate")).get("sha256"),data.get("candidate_sha256"))))throw denied();
        if(lane.equals("db")){Map<String,Object> plan=object(row.get("plan"));if(!Objects.equals(plan.get("kind"),data.get("kind"))||!Objects.equals(plan.get("snapshot_id"),data.get("snapshot_id")))throw denied();}
        long generation=lane.equals("server")?integer(row,"before_generation"):-1;
        if(lane.equals("server")&&generation<0)throw denied();
        String actor=OwnerTransport.id(text(row,"actor_id"));
        String action=lane.equals("server")?text(row,"action"):lane.equals("app")?"Update candidate "+hash(text(row,"candidate_sha256")):
            "Database "+text(object(row.get("plan")),"kind")+" • snapshot "+Objects.toString(object(row.get("plan")).get("snapshot_id"),"new backup");
        String summary="Test operation: "+action+"\nTarget: "+target+"\nOperation: "+op+"\nDigest: "+digest+
            (generation>=0?"\nLast observed generation: "+generation:"")+"\nPreview expiry (UTC epoch): "+integer(row,"expires_at_epoch");
        pending=new Pending(lane,op,target,digest,actor,summary,generation);return row;
    }
    private boolean scope(Map<String,Object> row){return "android".equals(text(row,"client"))&&org.equals(text(row,"org_id"))&&event.equals(text(row,"event_id"))&&device.equals(text(row,"device_id"));}
    public Map<String,Object> serverPreview(String op,String target,String action)throws IOException{
        if(!"start".equals(action)&&!"stop".equals(action)&&!"restart".equals(action))throw denied();
        return preview("server",op,target,fields("action",action));
    }
    public Map<String,Object> applicationPreview(String op,String target,String sha)throws IOException{return preview("app",op,target,fields("candidate_sha256",hash(sha)));}
    public Map<String,Object> databasePreview(String op,String target,String kind,String snapshot)throws IOException{
        if("backup".equals(kind)||"create".equals(kind)||"update".equals(kind)){if(snapshot!=null)throw denied();}else if("restore".equals(kind)||"migrate".equals(kind)||"reset".equals(kind)||"delete".equals(kind))OwnerTransport.id(snapshot);else throw denied();
        return preview("db",op,target,fields("kind",kind,"snapshot_id",snapshot));
    }
    public boolean registeredMode(){return transport instanceof BoundOwnerTransport&&((BoundOwnerTransport)transport).registeredMode();}
    public boolean boundLevel0(){return transport instanceof BoundOwnerTransport&&!registeredMode();}
    public boolean boundBenchCheck(){return transport instanceof BoundOwnerTransport;}
    public boolean freshRegisteredCheck(){return registeredMode()&&((BoundOwnerTransport)transport).registeredFresh();}
    private void checkWakeFresh()throws IOException{
        if(registeredMode()){if(!freshRegisteredCheck())throw new IOException("Sign in again with fresh owner MFA.");}
        else stepUp();
    }
    private boolean level0Recovery(){return recoveryRequired&&recoveryReady&&recovery!=null;}
    public java.util.List<OwnerPresentation.Choice> level0List(String lane)throws IOException{
        if(!boundLevel0()||!lane.matches("device-admin|promotion"))throw denied();
        level0Selection=null;
        Level0Choices.Selection selected=Level0Choices.parse(lane,call(lane+"-list",fields()),device,clock.getAsLong());
        level0Selection=selected;return selected.choices();
    }
    public Map<String,Object> level0Preview(String lane,String op,String choice)throws IOException{
        if(!boundLevel0()||!level0Recovery()||!canStartNew()||level0Selection==null||!lane.equals(level0Selection.lane))throw denied();
        OwnerTransport.id(op);
        Level0Choices.Selection prior=level0Selection;level0Selection=null;
        Level0Choices.Option selected=prior.require(choice,clock.getAsLong());
        Level0Choices.Selection fresh=Level0Choices.parse(lane,call(lane+"-list",fields()),device,clock.getAsLong());
        if(!prior.report.equals(fresh.report)||!selected.equals(fresh.require(choice,clock.getAsLong())))throw denied();
        if(recoveryRequired&&pending!=null&&pending.state.matches("completed|failed"))recovery.settled(pending.record(pending.state));
        pending=null;
        Map<String,Object> data=lane.equals("promotion")?fields("operation_id",op,"target",selected.target,"direction",selected.action):
            fields("operation_id",op,"target_id",selected.target,"action",selected.action);
        stepUp();
        Map<String,Object> row=call(lane+"-preview",data);String digest=hash(text(row,"digest"));long deadline=integer(row,"expires_at_epoch");
        if(!"previewed".equals(text(row,"state"))||!op.equals(text(row,"operation_id"))||!selected.target.equals(text(row,"target_id"))||!scope(row)||deadline<=clock.getAsLong())throw denied();
        Level0Choices.checkBefore(fresh,row);
        String plan=Level0Choices.review(selected,row);
        String summary="Synthetic Level 0 only: "+plan+"\nTarget: "+selected.target+"\nOperation: "+op+"\nDigest: "+digest+"\nPreview expiry (UTC epoch): "+deadline;
        if(summary.length()>4096)throw denied();
        pending=new Pending(lane,op,selected.target,digest,OwnerTransport.id(text(row,"actor_id")),summary,-1);
        return row;
    }
    public Map<String,Object> benchCheckReview(String op)throws IOException{
        if(!boundBenchCheck()||!level0Recovery()||!canStartNew())throw denied();
        OwnerTransport.id(op);level0Selection=null;
        Pending prior=pending;
        boolean retire=prior!=null&&prior.state.matches("completed|failed");
        if(retire&&prior.operation.equals(op))throw denied(); // replay terminal via queue/reconcile only
        // Never discard the prior durable receipt for an unvalidated new review.
        Map<String,Object> row=call("bench-check-review",fields("request_id",op));
        BenchCheckReceipt.View v=BenchCheckReceipt.parse(row,op,true);long now=clock.getAsLong();
        if(!scope(row)||v.deadline<=now||v.deadline>Math.min(expiry,now+60))throw denied();
        if(retire)try{recovery.settled(prior.record(prior.state));}
        catch(IOException failure){recoveryReady=false;throw failure;}
        pending=new Pending("bench-check",op,"test-bench",v.digest,v.actor,v.summary,-1);
        return row;
    }
    public String benchCheckQueue()throws IOException{
        if(!boundBenchCheck()||!level0Recovery()||pending==null||!pending.lane.equals("bench-check")||!pendingView().canExecute())throw denied();
        Pending p=pending;
        if(p.state.equals("previewed")){
            // Untouched local preview: read the exact provider review again before
            // journaling uncertain intent. Expiry here is not an attempted queue.
            Map<String,Object> row=call("bench-check-review",fields("request_id",p.operation));
            BenchCheckReceipt.View reviewed=BenchCheckReceipt.parse(row,p.operation,true);
            if(!scope(row)||!p.actor.equals(reviewed.actor)||!p.digest.equals(reviewed.digest)||
               !p.summary.equals(reviewed.summary)||clock.getAsLong()>=reviewed.deadline)throw denied();
            checkWakeFresh();
            if(clock.getAsLong()>=reviewed.deadline)throw denied();
        }else checkWakeFresh();
        // Persist exact request and reviewed manifest before the first potentially
        // mutating request; uncertain/unknown reconciliation keeps the same ID.
        if(!p.state.equals("completed")){p.state="uncertain";recovery.save(p.record("uncertain"));}
        try{
            Map<String,Object> row=call("bench-check-queue",fields("request_id",p.operation,"review_digest",p.digest));
            BenchCheckReceipt.View v=BenchCheckReceipt.parse(row,p.operation,false);
            if(!scope(row)||!p.actor.equals(v.actor)||!p.digest.equals(v.digest)||!p.summary.equals(v.summary)||
               (p.state.equals("completed")&&!v.state.equals("completed")))throw denied();
            recovery.save(p.record(v.state));p.state=v.state;return v.status;
        }catch(IOException|RuntimeException failure){if(!p.state.equals("completed"))p.state="uncertain";throw failure;}
    }
    private Map<String,Object> transition(String command)throws IOException{
        if(pending==null||!recoveryAvailable())throw denied();Pending p=pending;
        if(p.lane.equals("bench-check"))throw denied();
        if(p.lane.matches("device-admin|promotion")&&(!boundLevel0()||!level0Recovery()))throw denied();
        boolean approving="approve".equals(command);
        if(approving?!p.state.matches("previewed|approval-uncertain"):!p.state.matches("approved|uncertain|completed|failed|unknown"))throw denied();
        String uncertain=approving?"approval-uncertain":"uncertain";
        // Before any potentially mutating HTTP request, preserve the exact reviewed
        // operation/digest. Replays use the same IDs, never a new operation.
        if(recoveryRequired){p.state=uncertain;recovery.save(p.record(uncertain));}
        try{
            Map<String,Object> row=call(p.lane+"-"+command,fields("operation_id",p.operation,"digest",p.digest));String state=text(row,"state");
            if(!p.operation.equals(text(row,"operation_id"))||!p.target.equals(text(row,"target_id"))||!p.digest.equals(text(row,"digest"))||
                !p.actor.equals(text(row,"actor_id"))||!scope(row)||(approving?!state.equals("approved"):!state.matches("completed|failed|unknown")))throw denied();
            if(p.lane.equals("server")&&(integer(row,"before_generation")!=p.beforeGeneration||(!approving&&!state.equals("unknown")&&integer(row,"after_generation")<p.beforeGeneration)))throw denied();
            if(recoveryRequired)recovery.save(p.record(state));
            p.state=state;return row;
        }catch(IOException|RuntimeException failure){p.state=uncertain;throw failure;}
    }
    public Map<String,Object> approve()throws IOException{return transition("approve");}
    public Map<String,Object> execute()throws IOException{return transition("execute");}
}
