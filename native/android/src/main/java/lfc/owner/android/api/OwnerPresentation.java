package lfc.owner.android.api;

import java.util.ArrayList;
import java.util.Collections;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/** Typed owner workspace choices and readable redacted summary; no new authority. */
public final class OwnerPresentation {
    private OwnerPresentation(){}
    public static final class Target {
        public final String id,kind,name;
        Target(String id,String kind,String name){this.id=id;this.kind=kind;this.name=name;}
        @Override public String toString(){return name+" • "+kind;}
    }
    public static final class Choice {
        public final String id,label;
        Choice(String id,String label){this.id=id;this.label=label;}
        @Override public String toString(){return label;}
    }
    public static List<Target> targets(Map<?,?> data){
        List<Target> out=new ArrayList<>(); Set<String> seen=new HashSet<>();
        for(Map<?,?> row:rows(data,"targets",100)){
            String id=OwnerTransport.id(text(row,"target_id",36)),kind=text(row,"kind",16),name=text(row,"name",128);
            if(!kind.matches("server|application|database")||!seen.add(id))throw denied();
            out.add(new Target(id,kind,name));
        }
        return Collections.unmodifiableList(out);
    }
    public static List<Target> filter(List<Target> source,String kind){
        List<Target> out=new ArrayList<>();for(Target row:source)if(row.kind.equals(kind))out.add(row);return Collections.unmodifiableList(out);
    }
    public static List<Choice> candidates(Map<?,?> data){return OwnerResources.application(data).choices;}
    public static List<Choice> backups(Map<?,?> data){return OwnerResources.database(data).choices;}
    public static String summary(Map<?,?> row){
        String overall=text(row,"status",24);if(!overall.matches("ready|partial|unavailable"))throw denied();
        Map<?,?> providers=object(row.get("providers"));Map<?,?> staff=object(providers.get("LFC-Staff-System")),reg=object(providers.get("LFC-Reg-System"));
        StringBuilder out=new StringBuilder("Ecosystem summary · TEST ONLY\n"+overall.toUpperCase(java.util.Locale.ROOT));
        int sourceCount=("ready".equals(staff.get("status"))?1:0)+("ready".equals(reg.get("status"))?1:0);
        out.append("\nSources available: ").append(sourceCount).append(" / 2");
        if(sourceCount==2){
            Object aligned=row.get("reference_aligned");
            if(!(aligned instanceof Boolean))throw denied();
            out.append(Boolean.TRUE.equals(aligned)?"\nEvent reference: aligned":"\nEvent reference: differs; review before using combined figures");
        }else out.append("\nEvent reference: unavailable for comparison");
        if("ready".equals(staff.get("status"))){
            Map<?,?> d=object(staff.get("data"));
            out.append("\n\nStaff & convention operations\nEvent: ").append(text(d,"event_state",24)).append(" · rev ").append(number(d,"event_revision"))
               .append("\nActive staff: ").append(number(d,"active_staff")).append("\nShifts: ").append(number(d,"shift_count"))
               .append(" · assigned: ").append(number(d,"shift_assignments")).append("\nVolunteer requests pending: ").append(number(d,"volunteer_pending"))
               .append("\nPanels pending / approved: ").append(number(d,"panel_pending")).append(" / ").append(number(d,"panel_approved"))
               .append("\nVendors pending / approved: ").append(number(d,"vendor_pending")).append(" / ").append(number(d,"vendor_approved"))
               .append("\nPublished program: ").append(number(d,"program_published")).append("\nStaff as of ").append(text(d,"as_of",40));
        }else if("unavailable".equals(staff.get("status")))out.append("\n\nStaff operations unavailable; no cached figures.");else throw denied();
        if("ready".equals(reg.get("status"))){
            Map<?,?> d=object(reg.get("data")),f=object(d.get("finance"));
            if(!Boolean.TRUE.equals(d.get("synthetic_only"))||!"USD".equals(f.get("currency")))throw denied();
            long badges=number(d,"badge_count"),checkin=number(d,"checked_in"),captured=number(f,"captured_minor"),refunded=number(f,"refunded_minor"),net=number(f,"net_minor");
            if(checkin>badges||refunded>captured||captured-refunded!=net||!(f.get("reconciled") instanceof Boolean))throw denied();
            out.append("\n\nRegistration & synthetic finance\nRegistration reference: ").append(text(d,"reference_state",24))
               .append(" / revision ").append(number(d,"reference_revision")).append("\nAttendees: ").append(number(d,"attendee_count"))
               .append("\nOrders confirmed / pending: ").append(number(d,"confirmed_orders")).append(" / ").append(number(d,"pending_orders"))
               .append("\nChecked in: ").append(checkin).append(" / ").append(badges).append("\nBadges not checked in: ").append(badges-checkin)
               .append("\nCaptured: ").append(money(captured)).append("\nRefunded: ").append(money(refunded)).append("\nNet: ").append(money(net))
               .append("\nPending payments / refunds: ").append(number(f,"pending_count")).append(" / ").append(number(f,"pending_refund_count"))
               .append("\nLedger mismatches: ").append(number(f,"mismatch_count")).append("\nReconciled: ").append(Boolean.TRUE.equals(f.get("reconciled"))?"yes":"not yet")
               .append("\nReg as of ").append(text(d,"as_of",40));
        }else if("unavailable".equals(reg.get("status")))out.append("\n\nRegistration/finance unavailable; no cached figures.");else throw denied();
        if(!"ready".equals(overall))out.append("\n\nPartial or unavailable data; do not infer zeros or live service health.");
        return out.toString();
    }
    private static String money(long n){return String.format(java.util.Locale.ROOT,"USD %d.%02d",n/100,n%100);}
    private static IllegalArgumentException denied(){return new IllegalArgumentException("Owner display data invalid");}
    private static Map<?,?> object(Object value){if(!(value instanceof Map))throw denied();return (Map<?,?>)value;}
    private static List<Map<?,?>> rows(Map<?,?> row,String key,int max){
        Object raw=row.get(key);if(!(raw instanceof List)||((List<?>)raw).size()>max)throw denied();List<Map<?,?>> out=new ArrayList<>();
        for(Object item:(List<?>)raw)out.add(object(item));return out;
    }
    private static String text(Map<?,?> row,String key,int max){
        Object raw=row.get(key);if(!(raw instanceof String)||((String)raw).isEmpty()||((String)raw).length()>max)throw denied();
        String s=(String)raw;for(int i=0;i<s.length();i++)if(Character.isISOControl(s.charAt(i)))throw denied();return s;
    }
    private static long number(Map<?,?> row,String key){Object raw=row.get(key);if(!(raw instanceof Long)||((Long)raw)<0||((Long)raw)>9007199254740991L)throw denied();return (Long)raw;}
}
