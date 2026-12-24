package lfc.owner.android.api;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;

/** Actual portable registered owner login, optional read-only scoped sample. */
public final class RegisteredOwnerDiagnosticsAndroidProbe {
    public static void main(String[] args)throws Exception{
        Path root=Path.of(args[0]);
        Map<?,?> cfg=(Map<?,?>)Json.parse(Files.readAllBytes(root.resolve("native-config.json")));
        RegisteredOwnerProfile p=RegisteredOwnerProfile.parse(Files.readString(root.resolve("registered-profile.json")),
            (String)cfg.get("ca_sha256"),(String)cfg.get("registered_profile_sha256"));
        KeyFactory factory=KeyFactory.getInstance("EC");
        PublicKey pub=factory.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(root.resolve("native-public.der"))));
        PrivateKey key=factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(root.resolve("native-test-private.der"))));
        BoundOwnerTransport transport=new BoundOwnerTransport((String)cfg.get("actual_local_tls"),p.org,p.event,p.device,p.peer,
            p.ca,p.caSha256,p.keySha256,pub,key,()->true,true);
        AtomicLong clock=new AtomicLong((Long)cfg.get("epoch"));
        char[] password="synthetic long owner password".toCharArray();
        BoundOwnerTransport.RegisteredAccess access=transport.registeredLogin(p.profileSha256,password,(String)cfg.get("otp"),clock::get);
        for(char c:password)if(c!='\0')throw new AssertionError("Password array retained");
        OwnerClient owner=new OwnerClient(transport,access.token,clock::get);
        if(!owner.registeredMode()||owner.boundLevel0())throw new AssertionError("Wrong authority");
        owner.enroll();owner.open();
        if(!"verified".equals(owner.status().get("state")))throw new AssertionError("Status unavailable");
        boolean enabled="enabled".equals(args[1]);
        if(enabled){
            String result=owner.registeredHostDiagnostics();
            if(!result.contains("Worker health not verified")||!result.contains("OS-visible test host resources")||!result.contains("Load average"))throw new AssertionError("Missing read-only sample");
            Map<String,Object> row=owner.serverDiagnostics(p.event);
            for(Object value:new Object[]{Boolean.TRUE,null}){
                Map<String,Object> bad=new HashMap<>(row);bad.put("worker_health_verified",value);
                try{HostSample.renderRegistered(bad,p.org,p.event,clock.get());throw new AssertionError("Health claim accepted");}
                catch(IllegalArgumentException denied){}
            }
            try{HostSample.renderRegistered(row,p.org,UUID.randomUUID().toString(),clock.get());throw new AssertionError("Foreign scope accepted");}
            catch(IllegalArgumentException denied){}
            try{HostSample.renderRegistered(row,p.org,p.event,clock.get()+31);throw new AssertionError("Stale sample accepted");}
            catch(IllegalArgumentException denied){}
            try{owner.serverDiagnostics(UUID.randomUUID().toString());throw new AssertionError("Foreign target accepted");}catch(java.io.IOException denied){}
        }else{
            try{owner.registeredHostDiagnostics();throw new AssertionError("Default diagnostics accepted");}catch(java.io.IOException denied){}
        }
        try{owner.targets();throw new AssertionError("General management accepted");}catch(java.io.IOException denied){}
        if(!owner.close(false))throw new AssertionError("Logout denied");
        System.out.println("Android actual registered host diagnostics; restricted default and scoped optional sample: "+enabled);
    }
}
