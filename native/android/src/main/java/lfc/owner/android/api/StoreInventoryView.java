package lfc.owner.android.api;

import java.util.Arrays;
import java.util.HashSet;
import java.util.Map;

/** Exact read-only registered TEST database inventory projection. */
public final class StoreInventoryView {
    private static final String[][] STORES={
        {"staff","LFC-Staff-System","Staff"},
        {"reg","LFC-Reg-System","Registration"},
        {"website","LFC-Website","Website"},
    };
    private static IllegalArgumentException deny(){return new IllegalArgumentException("Invalid TEST owning-store inventory");}
    private static Map<?,?> map(Object value,String... keys){
        if(!(value instanceof Map))throw deny();
        Map<?,?> row=(Map<?,?>)value;if(!row.keySet().equals(new HashSet<>(Arrays.asList(keys))))throw deny();return row;
    }
    private static String text(Map<?,?> row,String key){Object v=row.get(key);if(!(v instanceof String))throw deny();return (String)v;}
    private static long number(Map<?,?> row,String key){Object v=row.get(key);if(!(v instanceof Long))throw deny();return (Long)v;}
    private static boolean bool(Map<?,?> row,String key){Object v=row.get(key);if(!(v instanceof Boolean))throw deny();return (Boolean)v;}
    public static String render(Object value,String event,long now){
        Map<?,?> outer=map(value,"target_id","inventory");if(!OwnerTransport.id(event).equals(text(outer,"target_id")))throw deny();
        Map<?,?> data=map(outer.get("inventory"),"schema_version","profile","status","observed_at","current_sequence","generation",
                "retained_anchor","pending_recovery","stores","read_only","live_health_checked","operations_enabled");
        String state=text(data,"status");long stamp=number(data,"observed_at");
        if(number(data,"schema_version")!=1||!"test".equals(text(data,"profile"))||stamp<now-30||stamp>now+5||
                !bool(data,"read_only")||bool(data,"live_health_checked")||bool(data,"operations_enabled")||
                !Arrays.asList("available","busy","unavailable").contains(state))throw deny();
        StringBuilder out=new StringBuilder("TEST database inventory | READ ONLY\nStatus: ").append(state).append('\n');
        if(stamp<=now)out.append("Observation age: ").append(now-stamp).append(" s\n");
        else out.append("Observation clock offset: +").append(stamp-now).append(" s (within timestamp tolerance)\n");
        if(!"available".equals(state)){
            map(data.get("stores"));
            for(String k:new String[]{"current_sequence","generation","retained_anchor","pending_recovery"})if(data.get(k)!=null)throw deny();
            out.append("No verified inventory snapshot in this observation. Live database health not checked. No changes made.\n");
            return out.append("busy".equals(state)?"Test bench is busy. Refresh later. No cached values.\n":"Verified inventory unavailable. No cached values.\n").toString();
        }
        long seq=number(data,"current_sequence");String generation=text(data,"generation");
        if(seq<1||seq>2147483647L||!Arrays.asList("original","migrated","recovery").contains(generation))throw deny();
        out.append("Verified snapshot metadata, not live database health. No changes made.\n\n");
        out.append("Release sequence: ").append(seq).append(" | Generation: ").append(generation).append("\nRetained generation anchor: ")
                .append(bool(data,"retained_anchor")?"yes":"no").append(" | Pending recovery: ").append(bool(data,"pending_recovery")?"yes":"no").append("\n");
        Map<?,?> rows=map(data.get("stores"),"staff","reg","website");
        for(String[] store:STORES){
            Map<?,?> row=map(rows.get(store[0]),"owner","integrity","snapshot_bytes","applied_migrations","latest_migration");
            long bytes=number(row,"snapshot_bytes"),count=number(row,"applied_migrations"),latest=number(row,"latest_migration");
            if(!store[1].equals(text(row,"owner"))||!"verified".equals(text(row,"integrity"))||bytes<100||bytes>16777216L||count<0||count>1000||count!=latest)throw deny();
            out.append("\n").append(store[2]).append(" | Integrity verified\nMigration ").append(latest).append(" | ").append(bytes).append(" snapshot bytes\n");
        }
        return out.toString();
    }
    private StoreInventoryView(){}
}
