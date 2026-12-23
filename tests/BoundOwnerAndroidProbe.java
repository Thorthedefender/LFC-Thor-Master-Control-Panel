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

/** Portable fixture only: disposable test keys, actual TLS; not OS key acceptance. */
public final class BoundOwnerAndroidProbe {
    private static String text(Map<?,?> m,String name){return (String)m.get(name);}
    public static void main(String[] args)throws Exception{
        Path root=Path.of(args[0]);
        Map<?,?> m=(Map<?,?>)Json.parse(Files.readAllBytes(root.resolve("config.json")));
        String proof=Files.readString(root.resolve("proof.txt"),StandardCharsets.US_ASCII);
        KeyFactory factory=KeyFactory.getInstance("EC");
        PublicKey publicKey=factory.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(root.resolve("public.der"))));
        PrivateKey privateKey=factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(root.resolve("test-private.der"))));
        java.util.function.LongSupplier clock=()->System.currentTimeMillis()/1000L;
        // Wrong local expected peer: server returns real configured test challenge, no signing allowed.
        BoundOwnerTransport wrong=new BoundOwnerTransport(text(m,"origin"),text(m,"org"),text(m,"event"),text(m,"device"),
             "fd12::99",text(m,"ca_b64"),text(m,"ca_sha256"),text(m,"spki_sha256"),publicKey,privateKey,()->true,true);
        boolean denied=false;try{new OwnerClient(wrong,proof,clock).enroll();}catch(java.io.IOException ex){denied=true;}
        if(!denied)throw new IllegalStateException("Wrong peer accepted.");
        BoundOwnerTransport transport=new BoundOwnerTransport(text(m,"origin"),text(m,"org"),text(m,"event"),text(m,"device"),
             text(m,"approved_ipv6"),text(m,"ca_b64"),text(m,"ca_sha256"),text(m,"spki_sha256"),publicKey,privateKey,()->true,true);
        OwnerClient client=new OwnerClient(transport,proof,clock);
        client.enroll();client.open();
        if(!"verified".equals(client.status().get("state"))||!(client.targets().get("targets") instanceof java.util.List))throw new IllegalStateException("Owning status denied.");
        if(!client.close(false))throw new IllegalStateException("Session close not confirmed.");
        System.out.println("Native-style Android owner client: challenge-before-sign, verified bound TLS, session status, target list, logout, changed peer denial passed.");
    }
}
