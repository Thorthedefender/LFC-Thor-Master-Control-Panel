package lfc.owner.android;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import java.util.Base64;
import java.util.Map;
import java.util.UUID;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import lfc.owner.android.api.OwnerClient;
import lfc.owner.android.api.OwnerOperationJournal;
import lfc.owner.android.api.OwnerPresentation;

/** Actual isolated owner service: encrypted exact recovery across new native sessions. */
public final class OwnerRecoveryTest {
    private static void check(boolean value){if(!value)throw new AssertionError("Owner recovery invariant");}
    private static OwnerClient open(String[] a,String ca,String proof)throws Exception{
        OwnerClient client=new OwnerClient(a[0],a[2],a[3],a[4],ca,proof,()->System.currentTimeMillis()/1000L);
        client.enroll();client.open();return client;
    }
    public static void main(String[] a)throws Exception{
        String ca=Base64.getEncoder().encodeToString(Files.readAllBytes(Paths.get(a[1]))),proof=new String(Files.readAllBytes(Paths.get(a[5])),java.nio.charset.StandardCharsets.US_ASCII);
        Path path=Paths.get(a[6]).resolve("owner-recovery.lfc");
        KeyGenerator generator=KeyGenerator.getInstance("AES");generator.init(256);SecretKey key=generator.generateKey();
        String scope="aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"; // only a deterministic synthetic trust-scope label
        OwnerOperationJournal journal=new OwnerOperationJournal(path,key,a[2],a[3],a[4],scope);
        OwnerClient first=open(a,ca,proof);first.attachRecovery(journal);
        check(first.recoveryAvailable()&&first.canStartNew());
        String target=OwnerPresentation.filter(OwnerPresentation.targets(first.targets()),"server").get(0).id;
        String operation=UUID.randomUUID().toString();first.serverPreview(operation,target,"restart");first.stepUp();
        check("approved".equals(first.approve().get("state"))&&Files.exists(path)&&!first.canStartNew());
        OwnerOperationJournal.Record approved=journal.read();
        check(approved.operation.equals(operation)&&approved.state.equals("approved")&&approved.target.equals(target));
        byte[] encrypted=Files.readAllBytes(path);String encoded=new String(encrypted,java.nio.charset.StandardCharsets.ISO_8859_1);
        check(!encoded.contains(operation)&&!encoded.contains(proof)&&!encoded.contains(approved.digest));
        // Simulate an interrupted send: exact encrypted intent is marked uncertain.
        journal.save(new OwnerOperationJournal.Record(approved.lane,approved.operation,approved.target,approved.digest,approved.actor,approved.summary,approved.generation,"uncertain"));
        first.close(false);
        byte[] original=Files.readAllBytes(path),tampered=original.clone();tampered[tampered.length-1]^=1;Files.write(path,tampered);
        OwnerClient bad=open(a,ca,proof);bad.attachRecovery(journal);
        check(!bad.recoveryAvailable()&&!bad.canStartNew());
        try{bad.serverPreview(UUID.randomUUID().toString(),target,"restart");throw new AssertionError("Tampered recovery permitted new operation");}catch(IllegalArgumentException expected){}
        bad.close(false);check(java.util.Arrays.equals(tampered,Files.readAllBytes(path)));Files.write(path,original);
        OwnerOperationJournal wrong=new OwnerOperationJournal(path,key,a[2],a[3],UUID.randomUUID().toString(),scope);
        try{wrong.read();throw new AssertionError("Wrong device read owner journal");}catch(IOException expected){}
        OwnerClient resumed=open(a,ca,proof);resumed.attachRecovery(journal);
        check(resumed.recoveryAvailable()&&!resumed.canStartNew()&&resumed.pendingView().operation.equals(operation)&&resumed.pendingView().canExecute());
        try{resumed.serverPreview(UUID.randomUUID().toString(),target,"stop");throw new AssertionError("Uncertain owner operation replaced");}catch(IllegalArgumentException expected){}
        resumed.stepUp();Map<String,Object> receipt=resumed.execute();
        check("completed".equals(receipt.get("state"))&&receipt.get("operation_id").equals(operation)&&journal.read().state.equals("completed"));
        resumed.close(false);
        OwnerClient terminal=open(a,ca,proof);terminal.attachRecovery(journal);
        check(terminal.canStartNew()&&terminal.pendingView().state.equals("completed"));
        check(receipt.equals(terminal.execute()));
        // Only a new explicit preview after the terminal acknowledgement retires the old journal.
        terminal.serverPreview(UUID.randomUUID().toString(),target,"stop");check(!Files.exists(path));terminal.close(false);
        System.out.println("Actual owner Android encrypted recovery, wrong-device/tamper denial, exact uncertain replay and terminal receipt recovery passed.");
    }
}
