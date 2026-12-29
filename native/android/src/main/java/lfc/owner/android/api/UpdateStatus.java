package lfc.owner.android.api;

import java.util.Map;
import java.util.TreeMap;

/** Strict typed rendering of the authenticated owner's read-only host journal. */
public final class UpdateStatus {
    private UpdateStatus(){}
    private static IllegalArgumentException deny(){return new IllegalArgumentException("Update status invalid");}
    @SuppressWarnings("unchecked")
    private static Map<String,Object> object(Object value){if(!(value instanceof Map))throw deny();return (Map<String,Object>)value;}
    private static String text(Map<String,Object> row,String key){Object v=row.get(key);if(!(v instanceof String))throw deny();return (String)v;}
    private static long number(Map<String,Object> row,String key){Object v=row.get(key);if(!(v instanceof Long))throw deny();return (Long)v;}
    private static boolean bool(Map<String,Object> row,String key){Object v=row.get(key);if(!(v instanceof Boolean))throw deny();return (Boolean)v;}
    private static void keys(Map<String,Object> row,String... names){if(row.size()!=names.length)throw deny();for(String name:names)if(!row.containsKey(name))throw deny();}
    private static long release(Map<String,Object> row,String key,StringBuilder out){
        if(row.get(key)==null){out.append(key).append(": none\n");return 0;}
        Map<String,Object> release=object(row.get(key));keys(release,"sequence","release_id","components");
        long seq=number(release,"sequence");if(seq<1||seq>2147483647L)throw deny();OwnerTransport.id(text(release,"release_id"));
        Map<String,Object> components=object(release.get("components"));
        keys(components,"foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared","staff-service","registration-service","website-service","owner-service","staff-windows","attendee-staff-android","owner-windows","owner-android");
        out.append(key.equals("current")?"Committed sequence ":"Pending sequence ").append(seq).append('\n');
        for(String lane:new TreeMap<>(components).keySet()){
            String v=text(components,lane);if(!v.matches("0\\.1\\.0-dev\\.(0|[1-9][0-9]{0,5})"))throw deny();
            out.append("  ").append(lane).append(": ").append(v).append('\n');
        }
        return seq;
    }
    public static String render(Map<String,Object> envelope,String org,String event,long now){
        keys(envelope,"contract_version","profile","org_id","event_id","sampled_at_epoch","update");
        long sample=number(envelope,"sampled_at_epoch");
        if(!"1.0.0".equals(text(envelope,"contract_version"))||!"test".equals(text(envelope,"profile"))||!org.equals(text(envelope,"org_id"))||
            !event.equals(text(envelope,"event_id"))||sample<now-30||sample>now+5)throw deny();
        Map<String,Object> row=object(envelope.get("update"));
        keys(row,"schema_version","profile","status","channel","host_platform","current","pending","highwater","blocked","journal_result","live_health_verified");
        if(number(row,"schema_version")!=1||!"test".equals(text(row,"profile"))||bool(row,"live_health_verified"))throw deny();
        String status=text(row,"status");StringBuilder out=new StringBuilder("Host updater | test only | read-only\n");
        if(sample<=now)out.append("Observation age: ").append(now-sample).append(" s\n");
        else out.append("Observation clock offset: +").append(sample-now).append(" s (within timestamp tolerance)\n");
        if(!"available".equals(status)){
            if(!status.matches("busy|unavailable"))throw deny();
            for(String key:new String[]{"channel","host_platform","current","pending","highwater","blocked","journal_result"})if(row.get(key)!=null)throw deny();
            out.append("Status: ").append(status).append('\n');
            out.append("busy".equals(status)?"Host observation temporarily busy.\n":"Host observation unavailable.\n");
            return out.append("No cached release shown.\nLive health: not independently verified. No installation action.").toString();
        }
        String journal=text(row,"journal_result"),channel=text(row,"channel"),host=text(row,"host_platform");long high=number(row,"highwater");boolean blocked=bool(row,"blocked");
        if(!channel.matches("development-test|bench-fixture-test")||!host.matches("linux-x86_64-cpython312|linux-armv7-cpython312|linux-aarch64-cpython312|linux-armv7-cpython313")||
            !journal.matches("not-started|activating|activated|rollback-verified|manual-recovery-required")||high<0||high>2147483647L)throw deny();
        out.append("Status: available\nChannel: ").append(channel).append("\nHost: ").append(host).append("\nJournal: ").append(journal).append("\nHighwater: ").append(high).append('\n');
        long current=release(row,"current",out),pending=release(row,"pending",out);
        if(current>high||(pending!=0&&(pending!=high||pending<=current))||(pending!=0)!=journal.equals("activating")||
            blocked!=journal.equals("manual-recovery-required")||(journal.equals("not-started")&&(high!=0||current!=0))||(journal.equals("activated")&&(current==0||current!=high)))throw deny();
        out.append(blocked?"Manual recovery required.\n":"Manual recovery gate: clear.\n");
        if(current!=0&&high>current&&pending==0)
            out.append("Highwater ahead of committed sequence; no newer committed release shown.\n");
        return out.append("Live health: not independently verified.\nCommitted is not live service health. No installation action.").toString();
    }
}
