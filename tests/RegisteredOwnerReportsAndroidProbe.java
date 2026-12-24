package lfc.owner.android.api;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.function.LongSupplier;

/** Actual portable registered proof/session and independent redacted report view. */
public final class RegisteredOwnerReportsAndroidProbe {
    public static void main(String[] args)throws Exception{
        if(args.length!=2&&(args.length!=4||!"enabled".equals(args[1])))throw new IllegalArgumentException("probe arguments");
        Path root=Path.of(args[0]);
        Map<?,?> cfg=(Map<?,?>)Json.parse(Files.readAllBytes(root.resolve("native-config.json")));
        RegisteredOwnerProfile p=RegisteredOwnerProfile.parse(Files.readString(root.resolve("registered-profile.json")),
            (String)cfg.get("ca_sha256"),(String)cfg.get("registered_profile_sha256"));
        KeyFactory factory=KeyFactory.getInstance("EC");
        PublicKey pub=factory.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(root.resolve("native-public.der"))));
        PrivateKey key=factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(root.resolve("native-test-private.der"))));
        BoundOwnerTransport transport=new BoundOwnerTransport((String)cfg.get("actual_local_tls"),p.org,p.event,p.device,p.peer,
            p.ca,p.caSha256,p.keySha256,pub,key,()->true,true);
        LongSupplier clock=()->System.currentTimeMillis()/1000L;
        char[] pass="synthetic long owner password".toCharArray();
        BoundOwnerTransport.RegisteredAccess access=transport.registeredLogin(p.profileSha256,pass,(String)cfg.get("otp"),clock);
        for(char c:pass)if(c!='\0')throw new AssertionError("password retained");
        OwnerClient owner=new OwnerClient(transport,access.token,clock);owner.enroll();owner.open();
        if(!owner.registeredMode()||!"verified".equals(owner.status().get("state"))||owner.updateStatus().isEmpty())throw new AssertionError("registered status");
        boolean enabled="enabled".equals(args[1]);
        if(enabled){
            String view=owner.registeredUpdateReports();
            if(!view.contains("READ ONLY"))throw new AssertionError("read-only report text");
            if(args.length==4){
                if(!view.contains("UPDATE_ROLLBACK_VERIFIED | sequence "+args[2]+"\n")||!view.contains("UPDATE_ACTIVATED | sequence "+args[3]+"\n"))throw new AssertionError("exact history report text");
            }else if(!view.contains("UPDATE_ROLLBACK_VERIFIED | sequence 1\n"))throw new AssertionError("exact report text");
            Map<String,Object> snapshot=new HashMap<>();snapshot.put("schema_version",1L);snapshot.put("profile","test");
            snapshot.put("status","busy");snapshot.put("observed_at",clock.getAsLong());snapshot.put("rows",Collections.emptyList());
            snapshot.put("live_health_verified",false);snapshot.put("operations_enabled",false);
            Map<String,Object> response=new HashMap<>();response.put("target_id",p.event);response.put("reports",snapshot);
            if(!ReportView.render(response,p.event,clock.getAsLong()).contains("busy"))throw new AssertionError("busy text");
            snapshot.put("rows",Collections.singletonList(Collections.emptyMap()));
            try{ReportView.render(response,p.event,clock.getAsLong());throw new AssertionError("busy stale rows");}catch(IllegalArgumentException denied){}
            snapshot.put("rows",Collections.emptyList());snapshot.put("observed_at",clock.getAsLong()-31);
            try{ReportView.render(response,p.event,clock.getAsLong());throw new AssertionError("stale time");}catch(IllegalArgumentException denied){}
        }else{try{owner.registeredUpdateReports();throw new AssertionError("default report scope");}catch(java.io.IOException denied){}}
        try{owner.targets();throw new AssertionError("management enabled");}catch(java.io.IOException denied){}
        if(!owner.close(false))throw new AssertionError("logout");
        System.out.println("Android portable registered reports explicit enablement: "+enabled);
    }
}
