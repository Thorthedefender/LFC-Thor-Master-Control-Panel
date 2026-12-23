package lfc.owner.android.api;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;
import java.util.Set;

/** Exact redacted Master wake response. Receipt is not activation or Actions authority. */
final class BenchCheckReceipt {
    private BenchCheckReceipt(){}
    private static IllegalArgumentException denied(){return new IllegalArgumentException("Invalid bench check review or receipt");}
    private static void exact(Map<?,?> o,String... names){if(!o.keySet().equals(new HashSet<>(Arrays.asList(names))))throw denied();}
    private static Map<?,?> map(Object row){if(!(row instanceof Map))throw denied();return (Map<?,?>)row;}
    private static String text(Map<?,?> o,String k){Object v=o.get(k);if(!(v instanceof String))throw denied();return (String)v;}
    private static long n(Map<?,?> o,String k){Object v=o.get(k);if(!(v instanceof Long)||((Long)v)<0)throw denied();return (Long)v;}
    private static String hash(Map<?,?> o,String k){String v=text(o,k);if(!v.matches("[a-f0-9]{64}"))throw denied();return v;}
    static final class View {
        final String actor,digest,state,summary,status;
        final long deadline;
        View(String actor,String digest,String state,String summary,String status,long deadline){this.actor=actor;this.digest=digest;this.state=state;this.summary=summary;this.status=status;this.deadline=deadline;}
    }
    static View parse(Map<?,?> o,String request,boolean reviewing){
        exact(o,"request_id","actor_id","client","device_id","org_id","event_id","review_digest","expires_at_epoch","review","state","receipt","activation_authorized","actions_dispatch_authorized");
        if(!OwnerTransport.id(text(o,"request_id")).equals(request)||!"android".equals(text(o,"client"))||
           !Boolean.FALSE.equals(o.get("activation_authorized"))||!Boolean.FALSE.equals(o.get("actions_dispatch_authorized")))throw denied();
        for(String k:new String[]{"actor_id","device_id","org_id","event_id"})OwnerTransport.id(text(o,k));
        String actor=text(o,"actor_id"),digest=hash(o,"review_digest"),state=text(o,"state");
        long expiry=n(o,"expires_at_epoch");if(expiry==0)throw denied();
        if(reviewing?!state.equals("previewed"):!state.matches("completed|unknown"))throw denied();
        Map<?,?> review=map(o.get("review"));exact(review,"manifest_sha256","sequence","release_id");
        String manifest=hash(review,"manifest_sha256"),release=OwnerTransport.id(text(review,"release_id"));
        long sequence=n(review,"sequence");if(sequence<1||sequence>2147483647L)throw denied();
        String status="No receipt yet";
        if(!state.equals("completed")){if(o.get("receipt")!=null)throw denied();if(state.equals("unknown"))status="Queue outcome unknown; reconcile this exact request only.";}
        else{
            Map<?,?> receipt=map(o.get("receipt"));exact(receipt,"request_id","manifest_sha256","queued_at","expires_at","claimed_at","status","result");
            if(!request.equals(text(receipt,"request_id"))||!manifest.equals(hash(receipt,"manifest_sha256")))throw denied();
            long queued=n(receipt,"queued_at"),expires=n(receipt,"expires_at");
            if(expires<=queued||expires-queued!=1800)throw denied();
            status=text(receipt,"status");Set<String> valid=new HashSet<>(Arrays.asList("queued","processing","processed","expired","stale","abandoned"));
            if(!valid.contains(status))throw denied();
            if(status.matches("processing|processed|abandoned")){long claimed=n(receipt,"claimed_at");if(claimed<queued||claimed>=expires)throw denied();}
            else if(receipt.get("claimed_at")!=null)throw denied();
            if(status.equals("processed")){
                String result=text(receipt,"result");
                if(!result.matches("activated|current|rollback-verified|manual-recovery-required|activation-error|stage-denied|ci-denied|preflight-denied|replay-denied|source-unavailable|verify-denied|busy"))throw denied();
                status+=" ("+result+")";
            }else if(receipt.get("result")!=null)throw denied();
            status="Host receipt: "+status+" (receipt is not an activation authorization).";
        }
        String summary="Synthetic bench check: queue earlier ordinary approved-CI check only. No CI dispatch or release activation.\nRelease: "+release+
            "\nSequence: "+sequence+"\nManifest SHA-256: "+manifest+"\nTarget: test-bench\nOperation: "+request+
            "\nDigest: "+digest+"\nPreview expiry (UTC epoch): "+expiry;
        return new View(actor,digest,state,summary,status,expiry);
    }
}
