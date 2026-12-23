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

/** Actual bound Java wake client and encrypted portable recovery; no physical device. */
public final class BoundBenchCheckAndroidProbe {
    private static String text(Map<?,?> m,String name){return (String)m.get(name);}
    public static void main(String[] args)throws Exception{
        Path root=Path.of(args[0]);Map<?,?> m=(Map<?,?>)Json.parse(Files.readAllBytes(root.resolve("config.json")));
        String proof=Files.readString(root.resolve("proof.txt"),StandardCharsets.US_ASCII);
        KeyFactory factory=KeyFactory.getInstance("EC");
        PublicKey publicKey=factory.generatePublic(new X509EncodedKeySpec(Files.readAllBytes(root.resolve("public.der"))));
        PrivateKey privateKey=factory.generatePrivate(new PKCS8EncodedKeySpec(Files.readAllBytes(root.resolve("test-private.der"))));
        java.util.concurrent.atomic.AtomicLong offset=new java.util.concurrent.atomic.AtomicLong();
        java.util.function.LongSupplier clock=()->System.currentTimeMillis()/1000L+offset.get();
        BoundOwnerTransport transport=new BoundOwnerTransport(text(m,"origin"),text(m,"org"),text(m,"event"),text(m,"device"),
            text(m,"approved_ipv6"),text(m,"ca_b64"),text(m,"ca_sha256"),text(m,"spki_sha256"),publicKey,privateKey,()->true,true);
        OwnerClient client=new OwnerClient(transport,proof,clock);
        client.enroll();client.open();String op=java.util.UUID.randomUUID().toString();
        try{client.benchCheckReview(op);throw new AssertionError("Wake without encrypted recovery accepted");}catch(IllegalArgumentException expected){}
        javax.crypto.KeyGenerator generator=javax.crypto.KeyGenerator.getInstance("AES");generator.init(256);
        OwnerOperationJournal journal=new OwnerOperationJournal(root.resolve("wake-journal"),generator.generateKey(),
                text(m,"org"),text(m,"event"),text(m,"device"),text(m,"ca_sha256"));
        client.attachRecovery(journal);
        client.benchCheckReview(op);
        offset.set(61);
        try{client.benchCheckQueue();throw new AssertionError("Expired untouched review queued");}catch(IllegalArgumentException expected){}
        if(journal.read()!=null||!client.canStartNew()||!client.pendingView().state.equals("previewed"))throw new AssertionError("Expired untouched review incorrectly recorded as uncertain");
        offset.set(0);op=java.util.UUID.randomUUID().toString();
        Map<String,Object> review=client.benchCheckReview(op);
        Map<String,Object> altered=new java.util.LinkedHashMap<>(review);
        altered.put("activation_authorized",Boolean.TRUE);
        try{BenchCheckReceipt.parse(altered,op,true);throw new AssertionError("Activation authority accepted");}catch(IllegalArgumentException expected){}
        altered=new java.util.LinkedHashMap<>(review);altered.put("request_id",java.util.UUID.randomUUID().toString());
        try{BenchCheckReceipt.parse(altered,op,true);throw new AssertionError("Wrong request accepted");}catch(IllegalArgumentException expected){}
        altered=new java.util.LinkedHashMap<>(review);altered.put("actor_id","invalid");
        try{BenchCheckReceipt.parse(altered,op,true);throw new AssertionError("Wrong actor format accepted");}catch(IllegalArgumentException expected){}
        OwnerClient.PendingView pending=client.pendingView();
        if(!"previewed".equals(review.get("state"))||pending.canApprove()||!pending.canExecute()||!pending.summary.contains("Manifest SHA-256: ")||
            !pending.summary.contains("No CI dispatch or release activation"))throw new AssertionError("Exact wake review failed");
        try{client.approve();throw new AssertionError("Separate approval accepted");}catch(IllegalArgumentException expected){}
        try{client.execute();throw new AssertionError("Generic execution accepted");}catch(IllegalArgumentException expected){}
        if(!client.benchCheckQueue().contains("unknown")||!journal.read().state.equals("unknown"))throw new AssertionError("Lost receipt not preserved");
        if(client.canStartNew())throw new AssertionError("Unknown allowed different request");
        client.close(false);
        client=new OwnerClient(transport,proof,clock);client.enroll();client.open();client.attachRecovery(journal);
        if(!client.pendingView().operation.equals(op)||!client.pendingView().state.equals("unknown"))throw new AssertionError("Recovery changed request");
        if(!client.benchCheckQueue().contains("Host receipt: queued")||!journal.read().state.equals("completed"))throw new AssertionError("Exact reconciliation failed");
        if(!client.benchCheckQueue().contains("Host receipt: queued"))throw new AssertionError("Completed replay failed");
        try{client.benchCheckReview(op);throw new AssertionError("Completed review reused rather than replayed");}catch(IllegalArgumentException expected){}
        if(!journal.read().operation.equals(op)||!journal.read().state.equals("completed")||!client.pendingView().state.equals("completed"))throw new AssertionError("Same-ID review retired terminal receipt");
        String next=java.util.UUID.randomUUID().toString();
        Files.createFile(root.resolve("fail-review"));
        try{client.benchCheckReview(next);throw new AssertionError("Unavailable new review accepted");}catch(java.io.IOException expected){}
        finally{Files.delete(root.resolve("fail-review"));}
        if(!journal.read().operation.equals(op)||!journal.read().state.equals("completed")||!client.pendingView().operation.equals(op))throw new AssertionError("Failed new review retired terminal receipt");
        if(!client.benchCheckQueue().contains("Host receipt: queued"))throw new AssertionError("Preserved terminal receipt not recoverable");
        if(!client.benchCheckReview(next).get("state").equals("previewed")||journal.read()!=null||!client.pendingView().operation.equals(next))throw new AssertionError("Validated new review did not retire old terminal receipt");
        client.close(false);
        System.out.println("Actual Android bound TLS bench-check review, durable lost receipt and same-ID recovery, completed replay passed.");
    }
}
