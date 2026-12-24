package lfc.owner.android.api;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.function.LongSupplier;

/** Actual portable registered proof/session and independent redacted owning-store inventory. */
public final class RegisteredOwnerInventoryAndroidProbe {
    public static void main(String[] args)throws Exception{
        if(args.length!=2)throw new IllegalArgumentException("probe arguments");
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
        if(!owner.registeredMode()||!"verified".equals(owner.status().get("state")))throw new AssertionError("registered status");
        boolean enabled="enabled".equals(args[1]);
        if(enabled){
            String view=owner.registeredStoreInventory();
            if(!view.contains("READ ONLY")||!view.contains("Staff | Integrity verified")||!view.contains("Migration 19")||
               !view.contains("Registration | Integrity verified")||!view.contains("Migration 14")||!view.contains("Website | Integrity verified"))throw new AssertionError("exact inventory display");
        }else{try{owner.registeredStoreInventory();throw new AssertionError("default inventory scope");}catch(java.io.IOException denied){}}
        try{owner.databaseStatus(p.event);throw new AssertionError("legacy database status is not a registered inventory grant");}catch(java.io.IOException denied){}
        try{owner.targets();throw new AssertionError("management enabled");}catch(java.io.IOException denied){}
        if(!owner.close(false))throw new AssertionError("logout");
        System.out.println("Android portable registered inventory explicit enablement: "+enabled);
    }
}
