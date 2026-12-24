package lfc.owner.android.api;

import java.nio.file.*;
import java.security.*;
import java.security.spec.*;
import java.util.*;
import java.util.concurrent.atomic.AtomicLong;
import javax.crypto.spec.SecretKeySpec;

/** Actual portable Android registered login and explicit same-request check. */
public final class RegisteredOwnerWakeAndroidProbe {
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
        if(!owner.registeredMode()||owner.boundLevel0()||!owner.boundBenchCheck()||!owner.freshRegisteredCheck())throw new AssertionError("Wrong authority");
        owner.enroll();owner.open();
        if(!"verified".equals(owner.status().get("state")))throw new AssertionError("Status unavailable");
        try{owner.targets();throw new AssertionError("General management accepted");}catch(java.io.IOException denied){}
        try{owner.registeredHostDiagnostics();throw new AssertionError("Wake-only host granted diagnostics");}catch(java.io.IOException denied){}
        try{owner.benchCheckReview(UUID.randomUUID().toString());throw new AssertionError("No-journal review accepted");}
        catch(IllegalArgumentException denied){}
        OwnerOperationJournal journal=new OwnerOperationJournal(root.resolve("native-registered-check.lfc"),new SecretKeySpec(new byte[32],"AES"),p.org,p.event,p.device,p.profileSha256);
        owner.attachRecovery(journal);
        String request=UUID.randomUUID().toString();
        if(!"previewed".equals(owner.benchCheckReview(request).get("state"))||journal.read()!=null)throw new AssertionError("Unexpected review");
        clock.addAndGet(61);
        try{owner.benchCheckQueue();throw new AssertionError("Stale local MFA accepted");}catch(java.io.IOException|IllegalArgumentException denied){}
        if(journal.read()!=null)throw new AssertionError("Stale preview recorded as an attempted queue");
        clock.addAndGet(-61);
        String result=owner.benchCheckQueue();
        if(!result.contains("queued")||!result.contains("not an activation authorization"))throw new AssertionError("Missing queue receipt");
        OwnerOperationJournal.Record record=journal.read();
        if(record==null||!record.operation.equals(request)||!record.state.equals("completed"))throw new AssertionError("Missing encrypted receipt");
        if(!owner.benchCheckQueue().equals(result))throw new AssertionError("Same-ID replay changed");
        if(!owner.close(false))throw new AssertionError("Logout denied");
        System.out.println("Android registered optional wake: actual protected TLS, restricted routes, local MFA expiry, durable same-ID review/receipt and logout passed.");
    }
}
