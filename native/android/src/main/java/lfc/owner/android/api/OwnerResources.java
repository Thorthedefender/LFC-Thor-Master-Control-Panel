package lfc.owner.android.api;

import java.time.Instant;
import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Strict typed current report for registered synthetic application/database targets. */
public final class OwnerResources {
    private OwnerResources(){}
    public static final class View {
        public final String text;
        public final List<OwnerPresentation.Choice> choices;
        private View(String text,List<OwnerPresentation.Choice> choices){this.text=text;this.choices=Collections.unmodifiableList(choices);}
    }
    private static IllegalArgumentException denied(){return new IllegalArgumentException("Invalid scoped test resource report");}
    private static Map<?,?> object(Object v){if(!(v instanceof Map))throw denied();return (Map<?,?>)v;}
    private static void exact(Map<?,?> row,String... keys){if(row.size()!=keys.length)throw denied();for(String k:keys)if(!row.containsKey(k))throw denied();}
    private static String text(Map<?,?> row,String k,int max){Object raw=row.get(k);if(!(raw instanceof String)||((String)raw).isEmpty()||((String)raw).length()>max)throw denied();String v=(String)raw;for(int i=0;i<v.length();i++)if(Character.isISOControl(v.charAt(i)))throw denied();return v;}
    private static String hash(Map<?,?> row,String k){String h=text(row,k,64);if(!h.matches("[a-f0-9]{64}"))throw denied();return h;}
    private static long number(Map<?,?> row,String k,long min,long max){Object v=row.get(k);if(!(v instanceof Long)||((Long)v)<min||((Long)v)>max)throw denied();return (Long)v;}
    private static List<?> rows(Map<?,?> row,String k,int max){Object v=row.get(k);if(!(v instanceof List)||((List<?>)v).size()>max)throw denied();return (List<?>)v;}
    private static String date(Map<?,?> row,String k){
        String v=text(row,k,24);
        if(!v.matches("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{3}Z")||v.startsWith("0000"))throw denied();
        try{java.time.LocalDateTime.parse(v.substring(0,v.length()-1));Instant.parse(v);}catch(java.time.DateTimeException invalid){throw denied();}
        return v;
    }
    private static final class Release {
        final String sha,version;final long interval;
        Release(Object value){Map<?,?> r=object(value);exact(r,"sha256","version","configuration");sha=hash(r,"sha256");version=text(r,"version",64);if(!version.matches("0\\.[123]\\.0-test"))throw denied();Map<?,?> c=object(r.get("configuration"));exact(c,"interval_ms");interval=number(c,"interval_ms",50,500);}
        String summary(){return version+" • heartbeat "+interval+" ms\nSHA-256: "+sha+"\n";}
    }
    public static View application(Map<?,?> o){
        exact(o,"current","health","generation","candidates");Release current=new Release(o.get("current"));
        String health=text(o,"health",16);if(!health.matches("running|stopped|unhealthy"))throw denied();
        long generation=number(o,"generation",0,9007199254740991L);
        StringBuilder out=new StringBuilder("Application control • SYNTHETIC TEST ONLY\nWorker health: "+health+"\nGeneration: "+generation+"\n\nCURRENT VERIFIED ARTIFACT\n"+current.summary()+"\nREGISTERED CANDIDATES\n");
        Set<String> seen=new HashSet<>(),versions=new HashSet<>();seen.add(current.sha);versions.add(current.version);
        List<OwnerPresentation.Choice> choices=new ArrayList<>();List<?> entries=rows(o,"candidates",32);
        for(Object entry:entries){Release r=new Release(entry);if(!seen.add(r.sha)||!versions.add(r.version))throw denied();out.append(r.summary()).append('\n');
            if("running".equals(health))choices.add(new OwnerPresentation.Choice(r.sha,r.version+" • "+r.interval+" ms • "+r.sha.substring(0,12)));}
        if(entries.isEmpty())out.append("None registered.\n");
        if(!"running".equals(health))out.append("Current worker is not ready; update choices disabled.\n");
        out.append("Registered candidates are test artifacts, not approved installations. Preview is independently verified and does not activate.");
        return new View(out.toString(),choices);
    }
    private static String bytes(long value){return value+" bytes ("+(value/1024)+" KiB)";}
    public static View database(Map<?,?> o){
        exact(o,"owner","engine","fixture","source","size_bytes","backups","restore_count");
        if(!"LFC-Reg-System".equals(o.get("owner"))||!"sqlite".equals(o.get("engine"))||!Boolean.TRUE.equals(o.get("fixture")))throw denied();
        Map<?,?> state=object(o.get("source"));exact(state,"schema_version","schema_sha256","content_sha256","integrity");
        long schema=number(state,"schema_version",0,2),size=number(o,"size_bytes",0,16*1024*1024),restores=number(o,"restore_count",0,16);
        String schemaHash=hash(state,"schema_sha256"),contentHash=hash(state,"content_sha256");
        if((schema==0)!=(size==0)||(schema==0?(!"absent".equals(state.get("integrity"))||!"92030b642658ab120f1229b153591c4244a901a1a85b5631d70df0400cf99cdf".equals(schemaHash)||!schemaHash.equals(contentHash)):!"verified".equals(state.get("integrity"))))throw denied();
        List<?> backups=rows(o,"backups",16);
        StringBuilder out=new StringBuilder("Database control • SYNTHETIC TEST ONLY\nOwning service: LFC-Reg-System\nEngine: SQLite\nIntegrity: "+(schema==0?"absent":"verified")+"\nSchema version: "+schema+"\nSize: "+bytes(size)+"\nSchema SHA-256: "+schemaHash+"\nContent fingerprint: "+contentHash+"\nIsolated restores: "+restores+"\n\nENCRYPTED BACKUPS ("+backups.size()+")\n");
        Set<String> seen=new HashSet<>();List<OwnerPresentation.Choice> choices=new ArrayList<>();String newest="";boolean matching=false;
        for(Object value:backups){
            Map<?,?> r=object(value);exact(r,"snapshot_id","created_at","sha256","schema_version","schema_sha256","size_bytes");
            String id=OwnerTransport.id(text(r,"snapshot_id",36)),created=date(r,"created_at"),sha=hash(r,"sha256"),backupSchema=hash(r,"schema_sha256");
            long version=number(r,"schema_version",1,2),length=number(r,"size_bytes",1,16*1024*1024+33);
            if(!seen.add(id))throw denied();if(version==schema&&schemaHash.equals(backupSchema))matching=true;
            if(created.compareTo(newest)>0)newest=created;
            out.append("Snapshot ").append(id).append("\nCreated: ").append(created).append(" • schema ").append(version).append(" • ").append(bytes(length)).append("\nCiphertext SHA-256: ").append(sha).append("\n\n");
            choices.add(new OwnerPresentation.Choice(id,"Schema "+version+" • "+created+" • "+id.substring(0,8)));
        }
        out.append(newest.isEmpty()?"No encrypted backup yet.\n":"Latest backup: "+newest+"\n");
        out.append(schema==0?"Source absent. Explicit create restores synthetic baseline.\n":schema==2?"No further registered migration.\n":matching?"Schema 1 backup available; exact content and migration plan checked at preview.\n":"Create a current schema 1 backup before migration.\n");
        out.append("Restore is isolated. Reset returns to schema 1; delete quarantines the source. Reset/delete require a fresh exact backup and approval.");
        return new View(out.toString(),choices);
    }
}
