package lfc.owner.android.api;

import java.nio.charset.StandardCharsets;
import java.util.*;

public final class StoreInventoryViewTest {
    private static void check(boolean condition){if(!condition)throw new AssertionError();}
    private static void reject(Object raw,String target,long now){boolean denied=false;try{StoreInventoryView.render(raw,target,now);}catch(IllegalArgumentException expected){denied=true;}check(denied);}
    private static Map<String,Object> row(String owner,long bytes,long migration){return new TreeMap<>(Map.of("owner",owner,"integrity","verified","snapshot_bytes",bytes,"applied_migrations",migration,"latest_migration",migration));}
    public static void main(String[] args)throws Exception{
        String id="bdfc80c7-8d57-4618-a276-ff42a4d979af";
        Map<String,Object> stores=new TreeMap<>(Map.of("staff",row("LFC-Staff-System",4096,19),"reg",row("LFC-Reg-System",512,14),"website",row("LFC-Website",8192,2)));
        Map<String,Object> data=new TreeMap<>();data.put("schema_version",1L);data.put("profile","test");data.put("status","available");data.put("observed_at",1000L);data.put("current_sequence",7L);data.put("generation","recovery");data.put("retained_anchor",true);data.put("pending_recovery",false);data.put("stores",stores);data.put("read_only",true);data.put("live_health_checked",false);data.put("operations_enabled",false);
        Map<String,Object> outer=Map.of("target_id",id,"inventory",data);
        String rendered=StoreInventoryView.render(outer,id,1000);check(rendered.contains("Staff | Integrity verified")&&rendered.contains("Migration 19")&&rendered.contains("Registration")&&rendered.contains("Website"));
        check(rendered.contains("Status: available")&&rendered.contains("Observation age: 0 s"));
        check(StoreInventoryView.render(outer,id,997).contains("Observation clock offset: +3 s"));
        check(StoreInventoryView.render(outer,id,1028).contains("Observation age: 28 s"));
        reject(outer,"ae4b84ec-1483-40e3-bca8-779501a90344",1000);reject(outer,id,1031);reject(outer,id,994);
        for(String key:List.of("operations_enabled","live_health_checked")){Map<String,Object> copy=new TreeMap<>(data);copy.put(key,true);reject(Map.of("target_id",id,"inventory",copy),id,1000);}
        for(String value:List.of("busy","unavailable")){
            Map<String,Object> copy=new TreeMap<>(data);copy.put("status",value);reject(Map.of("target_id",id,"inventory",copy),id,1000);
            copy.put("stores",Map.of());for(String key:List.of("current_sequence","generation","retained_anchor","pending_recovery"))copy.put(key,null);
            String held=StoreInventoryView.render(Map.of("target_id",id,"inventory",copy),id,1000);
            check(!held.contains("Migration")&&!held.contains("Verified snapshot metadata"));
            check(held.contains("No verified inventory snapshot in this observation.")&&held.contains("No cached values."));
            check(held.contains("Status: "+value)&&held.contains("Live database health not checked."));
        }
        for(String bad:List.of("path","sha256","credentials")){
            Map<String,Object> staff=row("LFC-Staff-System",4096,19);staff.put(bad,"hidden");Map<String,Object> all=new TreeMap<>(stores);all.put("staff",staff);
            Map<String,Object> copy=new TreeMap<>(data);copy.put("stores",all);reject(Map.of("target_id",id,"inventory",copy),id,1000);
        }
        for(long bytes:new long[]{99,16777217}){Map<String,Object> all=new TreeMap<>(stores);all.put("staff",row("LFC-Staff-System",bytes,19));Map<String,Object> copy=new TreeMap<>(data);copy.put("stores",all);reject(Map.of("target_id",id,"inventory",copy),id,1000);}
        System.out.println("Android portable exact store inventory renderer passed");
    }
}
