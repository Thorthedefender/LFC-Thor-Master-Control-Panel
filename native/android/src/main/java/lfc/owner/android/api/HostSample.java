package lfc.owner.android.api;

import java.util.List;
import java.util.Map;
import java.util.Locale;

/** Validated scoped diagnostics. OS-visible host metrics are not worker utilization or live control. */
public final class HostSample {
    private HostSample(){}
    private static IllegalArgumentException denied(){return new IllegalArgumentException("Invalid server diagnostics");}
    private static Map<?,?> object(Object raw){if(!(raw instanceof Map))throw denied();return (Map<?,?>)raw;}
    private static void keys(Map<?,?> row,String... fields){if(row.size()!=fields.length)throw denied();for(String key:fields)if(!row.containsKey(key))throw denied();}
    private static String text(Map<?,?> row,String key){Object v=row.get(key);if(!(v instanceof String))throw denied();return (String)v;}
    private static long number(Map<?,?> row,String key,long lo,long hi){Object v=row.get(key);if(!(v instanceof Long))throw denied();long n=(Long)v;if(n<lo||n>hi)throw denied();return n;}
    private static long number(Map<?,?> row,String key){return number(row,key,0,9007199254740991L);}
    private static String duration(long s){return (s/86400)+"d "+(s%86400/3600)+"h "+(s%3600/60)+"m";}
    private static String decimal(long n){return String.format(Locale.ROOT,"%d.%03d",n/1000,n%1000);}
    public static String render(Map<?,?> row,String org,String event,String target,long now){
        OwnerTransport.id(org);OwnerTransport.id(event);OwnerTransport.id(target);
        keys(row,"target_id","worker_status","uptime_seconds","maintenance_status","configuration","events","host_sample");
        String status=text(row,"worker_status"),maintenance=text(row,"maintenance_status");
        if(!target.equals(text(row,"target_id"))||!status.matches("running|stopped|unhealthy")||!maintenance.equals(status.equals("running")?"not-in-maintenance":status.equals("stopped")?"stopped":"unknown"))throw denied();
        Map<?,?> config=object(row.get("configuration"));keys(config,"heartbeat_interval_ms","health_timeout_ms");
        long interval=number(config,"heartbeat_interval_ms",50,500),timeout=number(config,"health_timeout_ms",500,5000);
        if(timeout<interval*4)throw denied();
        StringBuilder out=new StringBuilder("Registered synthetic server | TEST ONLY\nWorker: ").append(status)
            .append("\nWorker uptime: ").append(duration(number(row,"uptime_seconds"))).append("\nMaintenance: ").append(maintenance)
            .append("\nHeartbeat / timeout: ").append(interval).append(" / ").append(timeout).append(" ms\n");
        appendMetrics(out,row.get("host_sample"),org,event,now);
        Object events=row.get("events");if(!(events instanceof List)||((List<?>)events).size()>25)throw denied();out.append("\nRecent registered worker operations\n");
        if(((List<?>)events).isEmpty())out.append("No events.\n");
        for(Object raw:(List<?>)events){Map<?,?> e=object(raw);keys(e,"state","at_epoch");String state=text(e,"state");if(!state.matches("previewed|approved|executing|completed|failed|unknown"))throw denied();
            long stamp=number(e,"at_epoch",1,now+5);out.append(state).append(" / ").append(Math.max(0,now-stamp)).append(" seconds ago\n");}
        return out.toString();
    }
    public static String renderRegistered(Map<?,?> row,String org,String event,long now){
        OwnerTransport.id(org);OwnerTransport.id(event);
        keys(row,"target_id","host_sample","worker_health_verified");
        if(!event.equals(text(row,"target_id"))||!Boolean.FALSE.equals(row.get("worker_health_verified")))throw denied();
        StringBuilder out=new StringBuilder("Approved registered TEST bench | READ ONLY\nWorker health not verified; no control authority.\n");
        appendMetrics(out,row.get("host_sample"),org,event,now);
        return out.toString();
    }
    private static void appendMetrics(StringBuilder out,Object raw,String org,String event,long now){
        Map<?,?> sample=object(raw);keys(sample,"contract_version","profile","org_id","event_id","sampled_at_epoch","status","metrics");
        long sampled=number(sample,"sampled_at_epoch",1,9007199254740991L);
        if(!"1.0.0".equals(text(sample,"contract_version"))||!"test".equals(text(sample,"profile"))||
            !org.equals(text(sample,"org_id"))||!event.equals(text(sample,"event_id"))||sampled<now-30||sampled>now+5)throw denied();
        out.append("\nOS-visible test host resources | READ ONLY\n");
        String availability=text(sample,"status");
        if("unavailable".equals(availability)){if(sample.get("metrics")!=null)throw denied();out.append("Unavailable; no cached measurement.\n");}
        else if("ready".equals(availability)){
            Map<?,?> m=object(sample.get("metrics"));keys(m,"architecture","logical_cpus","memory_total_kib","memory_available_kib","fixture_disk_total_bytes","fixture_disk_free_bytes","os_uptime_seconds","load_1_milli","load_5_milli","load_15_milli");
            String arch=text(m,"architecture");if(!arch.matches("armv7l|aarch64|x86_64"))throw denied();
            long cpu=number(m,"logical_cpus",1,4096),mem=number(m,"memory_total_kib",1,9007199254740991L),available=number(m,"memory_available_kib",0,mem),
                disk=number(m,"fixture_disk_total_bytes",1,9007199254740991L),free=number(m,"fixture_disk_free_bytes",0,disk);
            out.append("Architecture: ").append(arch).append("\nLogical CPUs reported: ").append(cpu)
                .append("\nOS-visible memory available / total: ").append(available/1024).append(" / ").append(mem/1024).append(" MiB\nFixture filesystem free / total: ").append(free/1048576).append(" / ").append(disk/1048576).append(" MiB")
                .append("\nOS uptime: ").append(duration(number(m,"os_uptime_seconds"))).append("\nLoad average (1/5/15 min, not CPU %): ")
                .append(decimal(number(m,"load_1_milli",0,1000000000))).append(" / ").append(decimal(number(m,"load_5_milli",0,1000000000))).append(" / ").append(decimal(number(m,"load_15_milli",0,1000000000)))
                .append("\nOS-visible totals may differ from dedicated allocation. No change to host or service.\n");
        }else throw denied();
    }
}
