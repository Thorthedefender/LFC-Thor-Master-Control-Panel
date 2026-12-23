package lfc.owner.android.api;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.PublicKey;
import java.security.PrivateKey;
import java.security.spec.X509EncodedKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.Map;

public final class RegisteredOwnerAndroidProbe {
    public static void main(String[] args)throws Exception{
        Path root=Path.of(args[0]);
        Map<?,?> m=(Map<?,?>)Json.parse(Files.readAllBytes(root.resolve("native-config.json")));
        String ca=(String)m.get("ca_sha256"),pin=(String)m.get("registered_profile_sha256");
        String raw=Files.readString(root.resolve("registered-profile.json"),StandardCharsets.UTF_8);
        try{RegisteredOwnerProfile.parse(raw,ca,"0".repeat(64));throw new AssertionError("Wrong profile pin accepted.");}
        catch(IllegalArgumentException expected){}
        RegisteredOwnerProfile p=RegisteredOwnerProfile.parse(raw,ca,pin);
        KeyFactory factory=KeyFactory.getInstance("EC");
        PublicKey publicKey=factory.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(root.resolve("native-public.der"))));
        PrivateKey privateKey=factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(root.resolve("native-test-private.der"))));
        BoundOwnerTransport transport=new BoundOwnerTransport((String)m.get("actual_local_tls"),p.org,p.event,p.device,p.peer,
            p.ca,p.caSha256,p.keySha256,publicKey,privateKey,()->true,true);
        long now=(Long)m.get("epoch");
        char[] wrong="synthetic long owner password".toCharArray();
        try{transport.registeredLogin("0".repeat(64),wrong,(String)m.get("otp"),()->now);throw new AssertionError("Wrong scope accepted.");}
        catch(java.io.IOException expected){}
        for(char c:wrong)if(c!='\0')throw new AssertionError("Password array retained.");
        char[] password="synthetic long owner password".toCharArray();
        BoundOwnerTransport.RegisteredAccess access=transport.registeredLogin(pin,password,(String)m.get("otp"),()->now);
        for(char c:password)if(c!='\0')throw new AssertionError("Password array retained.");
        if(access.expiresAt!=now+300)throw new AssertionError("Unexpected registered proof expiry.");
        OwnerClient client=new OwnerClient(transport,access.token,()->now);
        if(!client.registeredMode()||client.boundLevel0())throw new AssertionError("Registered UI authority expanded.");
        client.enroll();client.open();
        if(!"verified".equals(client.status().get("state")))throw new AssertionError("Registered owner status unavailable.");
        client.updateStatus();
        try{client.targets();throw new AssertionError("Status-only owner access expanded.");}catch(java.io.IOException expected){}
        client.attachRecovery(new OwnerOperationJournal(root.resolve("default-status-only.lfc"),
            new javax.crypto.spec.SecretKeySpec(new byte[32],"AES"),p.org,p.event,p.device,p.profileSha256));
        try{client.benchCheckReview(java.util.UUID.randomUUID().toString());throw new AssertionError("Default status-only server granted check");}
        catch(java.io.IOException expected){}
        if(!client.close(false))throw new IllegalStateException("Registered logout denied.");
        try{client.enroll();throw new AssertionError("Closed proof accepted.");}catch(java.io.IOException expected){}
        System.out.println("Java registered owner public pin, exact login challenge, synthetic MFA, bound status and logout passed.");
    }
}
