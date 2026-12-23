package lfc.owner.android.api;

import java.util.*;

/** Provider-selected Level 0 operation choices. No typed raw keys or target IDs. */
final class Level0Choices {
    static IllegalArgumentException denied(){return new IllegalArgumentException("Level 0 selection or exact plan denied");}
    static String target(String value){if(value==null||!value.matches("main-server|website|staff-windows|ordinary-android"))throw denied();return value;}
    static Map<?,?> map(Object v){if(!(v instanceof Map))throw denied();return (Map<?,?>)v;}
    static void exact(Map<?,?> m,String... fields){if(!m.keySet().equals(new HashSet<>(Arrays.asList(fields))))throw denied();}
    static String text(Object v){if(!(v instanceof String)||!((String)v).matches("[ -~]{1,128}"))throw denied();return (String)v;}
    static boolean flag(Object v){if(!(v instanceof Boolean))throw denied();return (Boolean)v;}
    static long number(Object v){if(!(v instanceof Long)||(Long)v<0||(Long)v>9007199254740991L)throw denied();return (Long)v;}
    static List<?> list(Object v,int max){if(!(v instanceof List)||((List<?>)v).size()>max)throw denied();return (List<?>)v;}
    static String hash(Object v){String h=text(v);if(!h.matches("[a-f0-9]{64}"))throw denied();return h;}
    static final class Option {
        final String lane,target,action,label;final Map<?,?> snapshot;final long generation;
        Option(String l,String t,String a,String label,Map<?,?> snapshot,long g){lane=l;target=t;action=a;this.label=label;this.snapshot=snapshot;generation=g;}
        String id(){return action+":"+target;}
        public boolean equals(Object v){if(!(v instanceof Option))return false;Option o=(Option)v;return lane.equals(o.lane)&&id().equals(o.id())&&generation==o.generation&&snapshot.equals(o.snapshot);}
        public int hashCode(){return Objects.hash(lane,id(),generation,snapshot);}
    }
    static final class Selection{
        final String lane;final long issued,deadline;final Map<?,?> report;final Map<String,Option> options=new LinkedHashMap<>();
        Selection(String lane,long now,Map<?,?> report){this.lane=lane;issued=now;deadline=now+30;this.report=report;}
        void add(Option o){if(options.putIfAbsent(o.id(),o)!=null)throw denied();}
        Option require(String id,long now){Option o=options.get(id);if(o==null||now<issued||now>=deadline)throw denied();return o;}
        List<OwnerPresentation.Choice> choices(){List<OwnerPresentation.Choice> out=new ArrayList<>();for(Option o:options.values())out.add(new OwnerPresentation.Choice(o.id(),o.label));return Collections.unmodifiableList(out);}
    }
    static Selection parse(String lane,Map<?,?> data,String own,long now){
        Selection s=new Selection(lane,now,data);
        if(lane.equals("device-admin")){
            exact(data,"generation","reconciliation_required","registered","candidates");
            long generation=number(data.get("generation"));boolean blocked=flag(data.get("reconciliation_required"));
            Set<String> seen=new HashSet<>(),keys=new HashSet<>();Map<String,Integer> count=new HashMap<>();
            List<?> registered=list(data.get("registered"),64),candidates=list(data.get("candidates"),32);
            for(Object r:registered){Map<?,?> m=device(r);String id=text(m.get("device_id"));if(!seen.add(id)||!keys.add(hash(m.get("spki_sha256"))))throw denied();count.merge(text(m.get("client")),1,Integer::sum);}
            for(Object r:candidates){Map<?,?> m=device(r);String id=text(m.get("device_id"));if(!seen.add(id)||!keys.add(hash(m.get("spki_sha256")))||id.equals(own))throw denied();
                if(!blocked&&registered.size()<64)s.add(new Option(lane,id,"add","Add "+label(m),m,generation));}
            for(Object r:registered){Map<?,?> m=device(r);String id=text(m.get("device_id"));if(blocked||id.equals(own)||count.get(text(m.get("client")))<=1)continue;
                s.add(new Option(lane,id,"remove","Remove "+label(m),m,generation));}
        }else if(lane.equals("promotion")){
            exact(data,"simulation_only","production_install_allowed","targets");
            if(!flag(data.get("simulation_only"))||flag(data.get("production_install_allowed")))throw denied();
            Set<String> seen=new HashSet<>();
            for(Object r:list(data.get("targets"),4)){Map<?,?> m=map(r);exact(m,"target","installed","candidate","rollback","compatible","promote_eligible","rollback_eligible");String t=target(text(m.get("target")));if(!seen.add(t))throw denied();
                projection(m.get("installed"),t);projection(m.get("candidate"),t);projection(m.get("rollback"),t);flag(m.get("compatible"));
                for(String action:new String[]{"promote","rollback"})if(flag(m.get(action+"_eligible")))s.add(new Option(lane,t,action,action+" "+t,m,-1));}
            if(seen.size()!=4)throw denied();
        }else throw denied();
        return s;
    }
    static Map<?,?> device(Object v){Map<?,?> m=map(v);if(!m.keySet().equals(new HashSet<>(Arrays.asList("device_id","client","ipv6","spki_sha256"))))throw denied();
        OwnerTransport.id(text(m.get("device_id")));if(!text(m.get("client")).matches("android|windows"))throw denied();try{if(!BoundOwnerTransport.ula(text(m.get("ipv6"))))throw denied();}catch(Exception e){throw denied();}hash(m.get("spki_sha256"));return m;}
    static String label(Map<?,?> m){return text(m.get("client"))+" "+text(m.get("device_id"))+" "+text(m.get("ipv6"))+" key "+hash(m.get("spki_sha256"));}
    static Set<String> lanes(String t){
        switch(target(t)){
            case "main-server":return new HashSet<>(Arrays.asList("foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared","staff-service","registration-service","owner-service"));
            case "website":return Collections.singleton("website-service");
            case "staff-windows":return Collections.singleton("staff-windows");
            case "ordinary-android":return Collections.singleton("attendee-staff-android");
            default:throw denied();
        }
    }
    static boolean knownLane(String lane){for(String t:new String[]{"main-server","website","staff-windows","ordinary-android"})if(lanes(t).contains(lane))return true;return false;}
    static String projection(Object v,String target){Map<?,?> p=map(v);exact(p,"release_id","manifest_sha256","sequence","lanes");String release=OwnerTransport.id(text(p.get("release_id")));long seq=number(p.get("sequence"));String digest=hash(p.get("manifest_sha256"));Map<?,?> lanes=map(p.get("lanes"));
        if(seq==0||!lanes.keySet().equals(lanes(target)))throw denied();StringBuilder out=new StringBuilder(release+" #"+seq+" manifest "+digest);
        for(Map.Entry<?,?> entry:lanes.entrySet()){String name=text(entry.getKey());Map<?,?> row=map(entry.getValue());exact(row,"version","sha256","dependencies");
            out.append("\n").append(name).append(" ").append(text(row.get("version"))).append(" ").append(hash(row.get("sha256")));
            Set<String> seen=new HashSet<>();for(Object dep:list(row.get("dependencies"),32)){Map<?,?> d=map(dep);exact(d,"id","sha256");String id=text(d.get("id"));if(!knownLane(id)||id.equals(name)||!seen.add(id))throw denied();hash(d.get("sha256"));}}
        return out.toString();
    }
    static void checkBefore(Selection selection,Map<?,?> response){
        if(selection.lane.equals("device-admin")){if(!selection.report.equals(response.get("before")))throw denied();return;}
        Map<?,?> vector=map(response.get("before"));exact(vector,"main-server","website","staff-windows","ordinary-android");
        for(Object r:list(selection.report.get("targets"),4)){Map<?,?> m=map(r);String t=target(text(m.get("target")));if(!m.get("installed").equals(vector.get(t)))throw denied();}
    }
    static String review(Option o,Map<?,?> response){Map<?,?> p=map(response.get("plan"));
        if(o.lane.equals("device-admin")){
            exact(p,"action","device","generation");
            if(!o.action.equals(text(p.get("action")))||number(p.get("generation"))!=o.generation||!o.snapshot.equals(device(p.get("device"))))throw denied();
            return o.action+" device "+label(o.snapshot)+"\nInventory generation: "+o.generation;
        }
        exact(p,"target","direction","before","selected","affected_other_targets","simulation_only","production_install_allowed");
        if(!o.target.equals(target(text(p.get("target"))))||!o.action.equals(text(p.get("direction")))||!flag(p.get("simulation_only"))||flag(p.get("production_install_allowed"))||
           !o.snapshot.get("installed").equals(p.get("before"))||!o.snapshot.get(o.action.equals("promote")?"candidate":"rollback").equals(p.get("selected")))throw denied();
        StringBuilder affected=new StringBuilder();Set<String> seen=new HashSet<>();for(Object t:list(p.get("affected_other_targets"),3)){String a=target(text(t));if(a.equals(o.target)||!seen.add(a))throw denied();affected.append(a).append(" ");}
        return o.action+" "+o.target+"\nBefore: "+projection(p.get("before"),o.target)+"\nSelected: "+projection(p.get("selected"),o.target)+"\nAffected other targets: "+affected+"\nProduction install disabled.";
    }
}
