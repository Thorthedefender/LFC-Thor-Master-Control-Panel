package lfc.owner.android.api;

import java.time.Instant;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.HashSet;
import java.util.Arrays;

/** Bounded exact TEST outcome text; no raw records, stale data or health claims. */
public final class ReportView {
    private static final String[][] OUTCOMES={
        {"connected-readiness","account-probe-denied","CONNECTED_ACCOUNT_PROBE_DENIED","gate-denied"},
        {"connected-readiness","account-probe-timeout","CONNECTED_ACCOUNT_PROBE_TIMEOUT","gate-denied"},
        {"connected-readiness","backup-preflight-denied","CONNECTED_BACKUP_PREFLIGHT_DENIED","gate-denied"},
        {"connected-readiness","cohort-denied","CONNECTED_COHORT_DENIED","gate-denied"},
        {"connected-readiness","continuity-denied","CONNECTED_CONTINUITY_DENIED","gate-denied"},
        {"connected-readiness","diagnostic-activation-denied","CONNECTED_DIAGNOSTIC_ACTIVATION_DENIED","gate-denied"},
        {"connected-readiness","diagnostic-health-denied","CONNECTED_DIAGNOSTIC_HEALTH_DENIED","gate-denied"},
        {"connected-readiness","owner-service-doctor-denied","CONNECTED_OWNER_SERVICE_DOCTOR_DENIED","gate-denied"},
        {"connected-readiness","owner-service-endpoint-denied","CONNECTED_OWNER_SERVICE_ENDPOINT_DENIED","gate-denied"},
        {"connected-readiness","owner-service-process-denied","CONNECTED_OWNER_SERVICE_PROCESS_DENIED","gate-denied"},
        {"connected-readiness","owner-service-startup-denied","CONNECTED_OWNER_SERVICE_STARTUP_DENIED","gate-denied"},
        {"connected-readiness","registration-service-doctor-denied","CONNECTED_REGISTRATION_SERVICE_DOCTOR_DENIED","gate-denied"},
        {"connected-readiness","registration-service-endpoint-denied","CONNECTED_REGISTRATION_SERVICE_ENDPOINT_DENIED","gate-denied"},
        {"connected-readiness","registration-service-process-denied","CONNECTED_REGISTRATION_SERVICE_PROCESS_DENIED","gate-denied"},
        {"connected-readiness","registration-service-startup-denied","CONNECTED_REGISTRATION_SERVICE_STARTUP_DENIED","gate-denied"},
        {"connected-readiness","staff-service-doctor-denied","CONNECTED_STAFF_SERVICE_DOCTOR_DENIED","gate-denied"},
        {"connected-readiness","staff-service-endpoint-denied","CONNECTED_STAFF_SERVICE_ENDPOINT_DENIED","gate-denied"},
        {"connected-readiness","staff-service-process-denied","CONNECTED_STAFF_SERVICE_PROCESS_DENIED","gate-denied"},
        {"connected-readiness","staff-service-startup-denied","CONNECTED_STAFF_SERVICE_STARTUP_DENIED","gate-denied"},
        {"connected-readiness","test-rehearsal-health-failure","TEST_REHEARSAL_HEALTH_FAILURE","gate-denied"},
        {"connected-readiness","website-service-doctor-denied","CONNECTED_WEBSITE_SERVICE_DOCTOR_DENIED","gate-denied"},
        {"connected-readiness","website-service-endpoint-denied","CONNECTED_WEBSITE_SERVICE_ENDPOINT_DENIED","gate-denied"},
        {"connected-readiness","website-service-process-denied","CONNECTED_WEBSITE_SERVICE_PROCESS_DENIED","gate-denied"},
        {"connected-readiness","website-service-startup-denied","CONNECTED_WEBSITE_SERVICE_STARTUP_DENIED","gate-denied"},
        {"github-cache","busy","CACHE_BUSY","retry-later"},
        {"github-cache","ci-denied","CACHE_CI_DENIED","stage-only"},
        {"github-cache","current","CACHE_CURRENT","no-change"},
        {"github-cache","source-unavailable","CACHE_SOURCE_UNAVAILABLE","prior-stage-retained"},
        {"github-cache","staged","CACHE_STAGED","stage-only"},
        {"github-cache","verify-denied","CACHE_VERIFY_DENIED","prior-stage-retained"},
        {"host-updater","activated","UPDATE_ACTIVATED","health-checked"},
        {"host-updater","activation-error","UPDATE_ACTIVATION_ERROR","review-required"},
        {"host-updater","busy","UPDATE_BUSY","retry-later"},
        {"host-updater","current","UPDATE_CURRENT","no-change"},
        {"host-updater","manual-recovery-required","UPDATE_MANUAL_RECOVERY_REQUIRED","manual-recovery-required"},
        {"host-updater","preflight-denied","UPDATE_PREFLIGHT_DENIED","prior-release-retained"},
        {"host-updater","replay-denied","UPDATE_REPLAY_DENIED","prior-release-retained"},
        {"host-updater","rollback-verified","UPDATE_ROLLBACK_VERIFIED","known-good-restored"},
    };
    private static IllegalArgumentException deny(){return new IllegalArgumentException("Invalid TEST outcome report");}
    private static Map<?,?> map(Object value,String... keys){
        if(!(value instanceof Map))throw deny();
        Map<?,?> row=(Map<?,?>)value;
        Set<String> expected=new HashSet<>(Arrays.asList(keys));
        if(!row.keySet().equals(expected))throw deny();
        return row;
    }
    private static String text(Map<?,?> m,String k){Object v=m.get(k);if(!(v instanceof String))throw deny();return (String)v;}
    private static long number(Map<?,?> m,String k){Object v=m.get(k);if(!(v instanceof Long))throw deny();return (Long)v;}
    private static boolean valid(Map<?,?> m){
        for(String[] r:OUTCOMES)if(r[0].equals(text(m,"component"))&&r[1].equals(text(m,"result"))&&r[2].equals(text(m,"code"))&&r[3].equals(text(m,"recovery")))return true;
        return false;
    }
    public static String render(Object value,String event,long now){
        Map<?,?> outer=map(value,"target_id","reports");
        if(!OwnerTransport.id(event).equals(text(outer,"target_id")))throw deny();
        Map<?,?> m=map(outer.get("reports"),"schema_version","profile","status","observed_at","rows","live_health_verified","operations_enabled");
        long stamp=number(m,"observed_at");
        if(number(m,"schema_version")!=1||!"test".equals(text(m,"profile"))||stamp<now-30||stamp>now+5||
                !Boolean.FALSE.equals(m.get("live_health_verified"))||!Boolean.FALSE.equals(m.get("operations_enabled")))throw deny();
        String state=text(m,"status");
        if(!(m.get("rows") instanceof List))throw deny();
        List<?> rows=(List<?>)m.get("rows");
        if(rows.size()>20||!Arrays.asList("available","busy","unavailable").contains(state)||(!"available".equals(state)&&!rows.isEmpty()))throw deny();
        StringBuilder out=new StringBuilder("Recent TEST update outcomes | READ ONLY\nLocal redacted reports; not live health or CI proof.\nStatus: ").append(state).append('\n');
        if(stamp<=now)out.append("Observation age: ").append(now-stamp).append(" s\n");
        else out.append("Observation clock offset: +").append(stamp-now).append(" s (within timestamp tolerance)\n");
        if("busy".equals(state))return out.append("Report writer or updater is busy. Refresh later. No cached history.").toString();
        if("unavailable".equals(state))return out.append("Verified report snapshot unavailable. No cached history.").toString();
        out.append("Returned reports: ").append(rows.size()).append(" of at most 20; not complete history.\n");
        if(rows.isEmpty())return out.append("No release reports in this returned window.").toString();
        String prior="";List<String> lines=new ArrayList<>();
        for(Object raw:rows){
            Map<?,?> row=map(raw,"occurred_at_utc","component","result","code","recovery","release_sequence");
            String t=text(row,"occurred_at_utc");
            if(!t.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}Z")||
                    t.compareTo(prior)<0||!valid(row)||Integer.parseInt(t.substring(0,4))<1||
                    Integer.parseInt(t.substring(11,13))>23||Integer.parseInt(t.substring(14,16))>59||Integer.parseInt(t.substring(17,19))>59)throw deny();
            try{if(Instant.parse(t).getEpochSecond()>stamp+5)throw deny();}catch(java.time.format.DateTimeParseException invalid){throw deny();}
            prior=t;String line=t.substring(0,26)+" UTC | "+text(row,"code");
            if(row.get("release_sequence")!=null){long seq=number(row,"release_sequence");if(seq<1||seq>2147483647L)throw deny();line+=" | sequence "+seq;}
            lines.add(line+"\n"+text(row,"recovery")+"\n");
        }
        for(int i=lines.size()-1;i>=0;i--)out.append("\n").append(lines.get(i));
        return out.toString();
    }
    private ReportView(){}
}
