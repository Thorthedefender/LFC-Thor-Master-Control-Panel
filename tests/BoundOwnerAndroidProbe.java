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
        if(args.length>1){
            javax.crypto.KeyGenerator generator=javax.crypto.KeyGenerator.getInstance("AES");generator.init(256);
            OwnerOperationJournal journal=new OwnerOperationJournal(root.resolve("level0-journal"),generator.generateKey(),
                text(m,"org"),text(m,"event"),text(m,"device"),text(m,"ca_sha256"));
            java.util.List<OwnerPresentation.Choice> withoutJournal=client.level0List("device-admin");
            if(withoutJournal.isEmpty())throw new AssertionError("Device choice unavailable");
            try{client.level0Preview("device-admin",java.util.UUID.randomUUID().toString(),withoutJournal.get(0).id);throw new AssertionError("Bound Level0 preview without journal accepted");}catch(IllegalArgumentException expected){}
            try{client.approve();throw new AssertionError("Approval without journal accepted");}catch(IllegalArgumentException expected){}
            try{client.execute();throw new AssertionError("Execution without journal accepted");}catch(IllegalArgumentException expected){}
            client.attachRecovery(journal);
            java.util.List<OwnerPresentation.Choice> devices=client.level0List("device-admin");
            if(devices.size()!=1||!devices.get(0).id.startsWith("add:"))throw new AssertionError("Unexpected approved device choices");
            String selected=devices.get(0).id;
            try{client.level0Preview("device-admin",java.util.UUID.randomUUID().toString(),"remove:"+text(m,"device"));throw new AssertionError("Raw self-removal accepted");}catch(IllegalArgumentException expected){}
            client.level0List("device-admin");
            client.level0Preview("device-admin",java.util.UUID.randomUUID().toString(),selected);
            if(!client.pendingView().summary.contains("Inventory generation"))throw new AssertionError("Missing exact review");
            client.stepUp();client.approve();
            if(!journal.read().lane.equals("device-admin")||!journal.read().state.equals("approved"))throw new AssertionError("Missing recovery");
            client.stepUp();if(!"completed".equals(client.execute().get("state")))throw new AssertionError("Device add failed");
            devices=client.level0List("device-admin");OwnerPresentation.Choice removal=devices.stream().filter(c->c.id.equals(selected.replace("add:","remove:"))).findFirst().orElseThrow();
            client.level0Preview("device-admin",java.util.UUID.randomUUID().toString(),removal.id);
            client.stepUp();client.approve();client.stepUp();if(!"completed".equals(client.execute().get("state")))throw new AssertionError("Device remove failed");
            java.util.List<OwnerPresentation.Choice> targets=client.level0List("promotion");
            OwnerPresentation.Choice promote=targets.stream().filter(c->c.id.equals("promote:main-server")).findFirst().orElseThrow();
            client.level0Preview("promotion",java.util.UUID.randomUUID().toString(),promote.id);
            if(!client.pendingView().summary.contains("Production install disabled"))throw new AssertionError("Missing promotion safeguards");
            client.stepUp();client.approve();
            if(!journal.read().target.equals("main-server"))throw new AssertionError("Promotion journal target mismatch");
            client.stepUp();if(!"completed".equals(client.execute().get("state")))throw new AssertionError("Promotion failed");
            for(String target:new String[]{"website","staff-windows","ordinary-android"}){
                targets=client.level0List("promotion");OwnerPresentation.Choice next=targets.stream().filter(c->c.id.equals("promote:"+target)).findFirst().orElseThrow();
                client.level0Preview("promotion",java.util.UUID.randomUUID().toString(),next.id);
                client.stepUp();client.approve();client.stepUp();if(!"completed".equals(client.execute().get("state")))throw new AssertionError("Separate target promotion failed");
            }
            targets=client.level0List("promotion");
            if(targets.stream().anyMatch(c->c.id.equals("rollback:website")))throw new AssertionError("Incompatible rollback offered");
            OwnerPresentation.Choice reverseServer=targets.stream().filter(c->c.id.equals("rollback:main-server")).findFirst().orElseThrow();
            client.level0Preview("promotion",java.util.UUID.randomUUID().toString(),reverseServer.id);
            client.stepUp();client.approve();client.stepUp();if(!"completed".equals(client.execute().get("state")))throw new AssertionError("Prerequisite rollback failed");
            targets=client.level0List("promotion");OwnerPresentation.Choice rollback=targets.stream().filter(c->c.id.equals("rollback:website")).findFirst().orElseThrow();
            client.level0Preview("promotion",java.util.UUID.randomUUID().toString(),rollback.id);
            client.stepUp();client.approve();client.stepUp();if(!"completed".equals(client.execute().get("state")))throw new AssertionError("Separate rollback failed");
            // Confirm the encrypted journal preserves exact lane/target and refuses a fake production route.
            try{new OwnerOperationJournal.Record("promotion",java.util.UUID.randomUUID().toString(),"arbitrary-host","a".repeat(64),java.util.UUID.randomUUID().toString(),"invalid",-1,"approved");throw new AssertionError("Arbitrary promotion journal target accepted");}catch(java.io.IOException|IllegalArgumentException expected){}
            System.out.println("Bound Android typed device add/remove, four separate promotion targets, website rollback, exact encrypted journal passed.");
        }
        if(!client.close(false))throw new IllegalStateException("Session close not confirmed.");
        System.out.println("Native-style Android owner client: challenge-before-sign, verified bound TLS, session status, target list, logout, changed peer denial passed.");
    }
}
