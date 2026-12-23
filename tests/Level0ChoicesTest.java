package lfc.owner.android.api;
import java.util.*;
public final class Level0ChoicesTest {
    static void deny(Runnable f){try{f.run();throw new AssertionError("Unsafe selection accepted");}catch(IllegalArgumentException expected){}}
    public static void main(String[] args){
        String own=UUID.randomUUID().toString(),other=UUID.randomUUID().toString(),key="a".repeat(64),otherKey="b".repeat(64);
        Map<String,Object> self=Map.of("device_id",own,"client","android","ipv6","fd12::11","spki_sha256",key);
        Map<String,Object> candidate=Map.of("device_id",other,"client","android","ipv6","fd12::12","spki_sha256",otherKey);
        Level0Choices.Selection s=Level0Choices.parse("device-admin",Map.of("generation",1L,"reconciliation_required",false,"registered",List.of(self),"candidates",List.of(candidate)),own,100);
        if(s.choices().size()!=1)throw new AssertionError("Incorrect device choices");
        String id="add:"+other;
        s.require(id,129);
        deny(()->s.require(id,130));deny(()->s.require(id,99));deny(()->s.require("remove:"+own,100));
        Level0Choices.Option option=s.require(id,100);
        deny(()->Level0Choices.review(option,Map.of("plan",Map.of("action","add","device",candidate,"generation",2L))));
        if(!Level0Choices.review(option,Map.of("plan",Map.of("action","add","device",candidate,"generation",1L))).contains(otherKey))throw new AssertionError("Key not exposed for exact review");
        deny(()->Level0Choices.target("main-server; reboot"));
        deny(()->Level0Choices.parse("device-admin",Map.of("generation",1L,"reconciliation_required",true,"registered",List.of(self),"candidates",List.of(Map.of("device_id",other,"client","android","ipv6","fd12::12","spki_sha256",key))),own,100));
        deny(()->Level0Choices.parse("device-admin",Map.of("generation",1L,"reconciliation_required",true,"registered",List.of(self),"candidates",List.of(candidate,candidate)),own,100));
        deny(()->Level0Choices.parse("device-admin",Map.of("generation",1L,"reconciliation_required",true,"registered",List.of(self),"candidates",List.of(Map.of("device_id",other))),own,100));
        deny(()->Level0Choices.parse("device-admin",Map.of("generation",1L,"reconciliation_required",false,"registered",List.of(self),"candidates",List.of(candidate),"extra",true),own,100));
        Map<String,Object> lane=Map.of("version","0.1.0-dev.1","sha256",key,"dependencies",List.of());
        Map<String,Object> installed=Map.of("release_id",own,"manifest_sha256",key,"sequence",2L,"lanes",Map.of("website-service",lane));
        Map<String,Object> rollback=Map.of("release_id",other,"manifest_sha256",otherKey,"sequence",1L,"lanes",Map.of("website-service",lane));
        Level0Choices.Option reverse=new Level0Choices.Option("promotion","website","rollback","test",Map.of("installed",installed,"candidate",installed,"rollback",rollback),-1);
        Map<String,Object> plan=new HashMap<>(Map.of("target","website","direction","rollback","before",installed,"selected",rollback,"affected_other_targets",List.of("ordinary-android"),"simulation_only",true,"production_install_allowed",false));
        if(!Level0Choices.review(reverse,Map.of("plan",plan)).contains(otherKey))throw new AssertionError("Exact rollback review missing rollback release");
        plan.put("selected",installed);deny(()->Level0Choices.review(reverse,Map.of("plan",plan)));plan.put("selected",rollback);
        plan.put("affected_other_targets",List.of("website"));deny(()->Level0Choices.review(reverse,Map.of("plan",plan)));
        plan.put("affected_other_targets",List.of("staff-windows","staff-windows"));deny(()->Level0Choices.review(reverse,Map.of("plan",plan)));
        plan.put("affected_other_targets",List.of());plan.put("extra",true);deny(()->Level0Choices.review(reverse,Map.of("plan",plan)));
        deny(()->Level0Choices.projection(installed,"staff-windows"));
        deny(()->Level0Choices.projection(Map.of("release_id",own,"manifest_sha256",key,"sequence",0L,"lanes",Map.of("website-service",lane)),"website"));
        Map<String,Object> dep=Map.of("id","staff-service","sha256",key);
        deny(()->Level0Choices.projection(Map.of("release_id",own,"manifest_sha256",key,"sequence",1L,"lanes",Map.of("website-service",Map.of("version","0.1.0-dev.1","sha256",key,"dependencies",List.of(dep,dep)))),"website"));
        System.out.println("Level0 choices: expiry, clock rollback, self-removal, stale generation, target injection, duplicate identities/keys, malformed blocked rows, wrong rollback, affected self/duplicates and release projection tampering denied.");
    }
}
