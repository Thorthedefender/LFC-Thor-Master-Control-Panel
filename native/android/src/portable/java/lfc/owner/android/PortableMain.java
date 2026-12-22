package lfc.owner.android;

import lfc.owner.android.api.OwnerClient;
import lfc.owner.android.api.UpdateStatus;
import lfc.owner.android.api.Json;
import lfc.update.NativeOffer;
import lfc.update.NativeOfferSource;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.List;
import java.util.Map;
import java.util.UUID;

/** Portable Java exact native-owner provider integration fixture. */
public final class PortableMain {
    private PortableMain(){}
    @SuppressWarnings("unchecked")
    private static Map<String,Object> row(Object value){return (Map<String,Object>)value;}
    private static String target(Map<String,Object> map,String kind){
        for(Object o:(List<?>)map.get("targets")){Map<String,Object> item=row(o);if(kind.equals(item.get("kind")))return (String)item.get("target_id");}
        throw new IllegalStateException("Target missing");
    }
    private static void state(Map<String,Object> row,String expected){if(!expected.equals(row.get("state")))throw new IllegalStateException("Unexpected receipt state");}
    private static String op(){return UUID.randomUUID().toString();}
    public static void main(String[] a){
        try{
            if(a.length==12&&"--stage".equals(a[0])){
                NativeOfferSource source=new NativeOfferSource(a[1],a[6],"owner-android",Base64.getEncoder().encodeToString(Files.readAllBytes(Paths.get(a[2]))));
                NativeOfferSource.StageResult offer=source.stageTest(Paths.get(a[11]).toAbsolutePath(),Files.readAllBytes(Paths.get(a[3])),a[4],a[5],a[7],a[8],Long.parseLong(a[9]),Long.parseLong(a[10]));
                if(offer.installAllowed())throw new IllegalStateException("Install gate");
                System.out.println(offer.status+" "+offer.version+" "+offer.sequence);return;
            }
            if(a.length==11&&"--offer".equals(a[0])){
                NativeOfferSource source=new NativeOfferSource(a[1],a[6],"owner-android",Base64.getEncoder().encodeToString(Files.readAllBytes(Paths.get(a[2]))));
                NativeOffer.Verified offer=source.check(Files.readAllBytes(Paths.get(a[3])),a[4],a[5],a[7],a[8],Long.parseLong(a[9]),Long.parseLong(a[10]));
                if(offer.installAllowed())throw new IllegalStateException("Install gate");
                System.out.println(offer.status+" "+offer.version+" "+offer.sequence);return;
            }
            if(a.length==4&&"validate-update-json".equals(a[0])){
                byte[] raw=Files.readAllBytes(Paths.get(a[1]));if(raw.length>16384)throw new IllegalArgumentException();
                System.out.println(UpdateStatus.render(row(Json.parse(raw)),a[2],a[3],100));return;
            }
            if(a.length==5&&"validate-host-json".equals(a[0])){
                byte[] raw=Files.readAllBytes(Paths.get(a[1]));if(raw.length>16384)throw new IllegalArgumentException();
                System.out.println(lfc.owner.android.api.HostSample.render(row(Json.parse(raw)),a[2],a[3],a[4],100));return;
            }
            if(a.length!=7)throw new IllegalArgumentException();
            String certificate=Base64.getEncoder().encodeToString(Files.readAllBytes(Paths.get(a[1])));
            String proof=new String(Files.readAllBytes(Paths.get(a[5])),StandardCharsets.US_ASCII);
            OwnerClient client=new OwnerClient(a[0],a[2],a[3],a[4],certificate,proof,()->System.currentTimeMillis()/1000L);
            client.enroll();client.open();
            if("deny".equals(a[6]))System.exit(3);
            if("update-status".equals(a[6])||"update-status-arm313".equals(a[6])){
                String report=client.updateStatus();
                if(!report.contains("Committed sequence 1")||!report.contains("owner-service: 0.1.0-dev."+("update-status-arm313".equals(a[6])?"11":"9"))||("update-status-arm313".equals(a[6])&&!report.contains("Host: linux-armv7-cpython313"))||
                    !report.contains("No installation action."))throw new IllegalStateException("Update status mismatch");
                if(!client.close(false))throw new IllegalStateException("Signout failed");
                System.out.println("Android owner update status passed");return;
            }
            if("summary".equals(a[6])||"summary-partial".equals(a[6])){
                Map<String,Object> result=client.summaryStatus();String expected="summary".equals(a[6])?"ready":"partial";
                if(!expected.equals(result.get("status")))throw new IllegalStateException("Summary mismatch");
                String display=lfc.owner.android.api.OwnerPresentation.summary(result);
                if("summary".equals(a[6])?!display.contains("Captured: USD 10.01"):!display.contains("unavailable; no cached figures"))throw new IllegalStateException("Redacted dashboard display mismatch");
                Map<String,Object> section=row(row(result.get("providers")).get("LFC-Reg-System"));
                if("summary".equals(a[6])){
                    Map<String,Object> finance=row(row(section.get("data")).get("finance"));
                    if(!Long.valueOf(1001).equals(finance.get("captured_minor"))||!Boolean.TRUE.equals(finance.get("reconciled")))throw new IllegalStateException("Finance mismatch");
                }else if(section.size()!=1||!"unavailable".equals(section.get("status")))throw new IllegalStateException("Stale data");
                if(!client.close(false))throw new IllegalStateException("Signout failed");
                System.out.println("Android owner summary "+expected+" passed");return;
            }
            Map<String,Object> list=client.targets();if(lfc.owner.android.api.OwnerPresentation.targets(list).size()!=3)throw new IllegalStateException("Target display unavailable");String server=target(list,"server"),app=target(list,"application"),db=target(list,"database");
            client.targetStatus(server);String diagnostic=client.serverDiagnosticsDisplay(server);if(!diagnostic.contains("OS-visible test host resources")||!diagnostic.contains("Load average (1/5/15 min"))throw new IllegalStateException("Host sample unavailable");client.serverConfig(server,200,2000);
            client.stepUp();client.serverPreview(op(),server,"restart");state(client.approve(),"approved");Map<String,Object> receipt=client.execute();state(receipt,"completed");if(!receipt.equals(client.execute()))throw new IllegalStateException();
            Map<String,Object> info=client.applicationStatus(app);if(lfc.owner.android.api.OwnerPresentation.candidates(info).size()!=2)throw new IllegalStateException("Candidate display unavailable");String good=null,bad=null;
            for(Object o:(List<?>)info.get("candidates")){Map<String,Object> release=row(o);if("0.2.0-test".equals(release.get("version")))good=(String)release.get("sha256");if("0.3.0-test".equals(release.get("version")))bad=(String)release.get("sha256");}
            client.applicationPreview(op(),app,good);state(client.approve(),"approved");state(client.execute(),"completed");
            client.applicationPreview(op(),app,bad);state(client.approve(),"approved");state(client.execute(),"failed");
            client.databaseStatus(db);String backup=op();client.databasePreview(backup,db,"backup",null);state(client.approve(),"approved");state(client.execute(),"completed");
            if(lfc.owner.android.api.OwnerPresentation.backups(client.databaseStatus(db)).size()!=1)throw new IllegalStateException("Backup display unavailable");
            client.databasePreview(op(),db,"restore",backup);state(client.approve(),"approved");state(client.execute(),"completed");
            client.databasePreview(op(),db,"migrate",backup);state(client.approve(),"approved");state(client.execute(),"completed");
            if(!client.close(false)||client.active())throw new IllegalStateException("Signout failed");
            System.out.println("Owner Android portable TLS workflow passed");
        }catch(Exception e){System.err.println("Owner test workflow denied or unavailable");System.exit(2);}
    }
}
