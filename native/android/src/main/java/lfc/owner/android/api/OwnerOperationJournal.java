package lfc.owner.android.api;

import java.io.FileOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.Map;
import javax.crypto.Cipher;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** One scope-bound encrypted test recovery record. Never persists owner proof or session. */
public final class OwnerOperationJournal {
    private static final int LIMIT=16384;
    private final Path file;
    private final SecretKey key;
    private final byte[] aad;
    public OwnerOperationJournal(Path file,SecretKey key,String org,String event,String device,String trustScope)throws IOException{
        if(file==null||key==null||trustScope==null||!trustScope.matches("[a-f0-9]{64}"))throw new IOException("Invalid owner journal scope");
        this.file=file.toAbsolutePath();this.key=key;
        aad=("LFC-Owner-Android/operation-journal/v1|"+OwnerTransport.id(org)+"|"+OwnerTransport.id(event)+"|"+OwnerTransport.id(device)+"|"+trustScope).getBytes(StandardCharsets.US_ASCII);
        if(Files.isSymbolicLink(this.file)||Files.isSymbolicLink(this.file.getParent())||!Files.isDirectory(this.file.getParent(),LinkOption.NOFOLLOW_LINKS))throw new IOException("Private journal path unavailable");
    }
    public static final class Record {
        public final String lane,operation,target,digest,actor,summary,state;
        public final long generation;
        public Record(String lane,String operation,String target,String digest,String actor,String summary,long generation,String state)throws IOException{
            if(lane==null||!lane.matches("server|app|db|device-admin|promotion|bench-check")||digest==null||!digest.matches("[a-f0-9]{64}")||
               state==null||!state.matches("approval-uncertain|approved|uncertain|unknown|completed|failed")||summary==null||summary.isEmpty()||summary.length()>4096||
               generation< -1||("server".equals(lane)?generation<0:generation!=-1)||("bench-check".equals(lane)&&!state.matches("uncertain|unknown|completed")))throw new IOException("Invalid owner journal record");
            this.lane=lane;this.operation=id(operation);this.target=target(lane,target);this.actor=id(actor);this.digest=digest;this.summary=summary;this.generation=generation;this.state=state;
            if(!summary.contains("Operation: "+operation)||!summary.contains("Target: "+target)||!summary.contains("Digest: "+digest))throw new IOException("Owner recovery summary mismatch");
        }
        private static String target(String lane,String value)throws IOException{try{if(lane.equals("bench-check")){if(!"test-bench".equals(value))throw new IllegalArgumentException();return value;}return lane.equals("promotion")?Level0Choices.target(value):id(value);}catch(RuntimeException invalid){throw new IOException("Invalid owner journal target");}}
        private static String id(String s)throws IOException{try{return OwnerTransport.id(s);}catch(RuntimeException invalid){throw new IOException("Invalid owner journal identity");}}
        Record state(String next)throws IOException{return new Record(lane,operation,target,digest,actor,summary,generation,next);}
        Map<String,Object> data(){
            Map<String,Object> row=new LinkedHashMap<>();
            row.put("lane",lane);row.put("operation_id",operation);row.put("target_id",target);row.put("digest",digest);row.put("actor_id",actor);row.put("summary",summary);row.put("generation",generation);row.put("state",state);return row;
        }
        static Record from(Map<String,Object> row)throws IOException{
            if(!row.keySet().equals(new HashSet<>(Arrays.asList("lane","operation_id","target_id","digest","actor_id","summary","generation","state")))||!(row.get("generation") instanceof Long))throw new IOException("Invalid owner journal fields");
            try{return new Record((String)row.get("lane"),(String)row.get("operation_id"),(String)row.get("target_id"),(String)row.get("digest"),(String)row.get("actor_id"),(String)row.get("summary"),(Long)row.get("generation"),(String)row.get("state"));}
            catch(RuntimeException invalid){throw new IOException("Invalid owner journal fields");}
        }
        boolean same(Record other){return other!=null&&lane.equals(other.lane)&&operation.equals(other.operation)&&target.equals(other.target)&&digest.equals(other.digest)&&actor.equals(other.actor)&&summary.equals(other.summary)&&generation==other.generation;}
    }
    @SuppressWarnings("unchecked") public synchronized Record read()throws IOException{
        if(!Files.exists(file,LinkOption.NOFOLLOW_LINKS))return null;
        if(!Files.isRegularFile(file,LinkOption.NOFOLLOW_LINKS)||Files.size(file)>LIMIT+29)throw new IOException("Owner journal unavailable");
        byte[] raw,clear=null;
        try(java.nio.channels.SeekableByteChannel channel=Files.newByteChannel(file,java.nio.file.StandardOpenOption.READ,LinkOption.NOFOLLOW_LINKS);
            java.io.ByteArrayOutputStream out=new java.io.ByteArrayOutputStream()){
            ByteBuffer buffer=ByteBuffer.allocate(4096);int n;
            while((n=channel.read(buffer))!=-1){if(n==0)continue;if(out.size()+n>LIMIT+29)throw new IOException("Owner journal too large");out.write(buffer.array(),0,n);buffer.clear();}
            raw=out.toByteArray();
        }
        try{
            if(raw.length<29||raw[0]!=1)throw new IOException("Invalid owner journal envelope");
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key,new GCMParameterSpec(128,Arrays.copyOfRange(raw,1,13)));cipher.updateAAD(aad);
            clear=cipher.doFinal(raw,13,raw.length-13);Object parsed=Json.parse(clear);if(!(parsed instanceof Map))throw new IOException("Invalid journal");
            return Record.from((Map<String,Object>)parsed);
        }catch(Exception invalid){throw new IOException("Encrypted owner journal unavailable");}
        finally{if(clear!=null)Arrays.fill(clear,(byte)0);}
    }
    private void syncDirectory()throws IOException{
        try(java.nio.channels.FileChannel dir=java.nio.channels.FileChannel.open(file.getParent(),java.nio.file.StandardOpenOption.READ)){dir.force(true);}
        catch(RuntimeException failure){throw new IOException("Owner journal directory sync unavailable");}
    }
    /** Persist before approving or executing, never overwrite a different pending operation. */
    public synchronized void save(Record next)throws IOException{
        Record prior=read();if(prior!=null&&!prior.same(next))throw new IOException("Different owner operation pending");
        if(prior!=null&&prior.state.equals(next.state)){syncDirectory();return;}
        byte[] clear=CanonicalRequest.encode(next.data(),LIMIT);Path temporary=null;
        try{
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key);cipher.updateAAD(aad);
            byte[] nonce=cipher.getIV();if(nonce.length!=12)throw new IOException("Invalid owner journal nonce");
            byte[] ciphertext=cipher.doFinal(clear),raw=ByteBuffer.allocate(13+ciphertext.length).put((byte)1).put(nonce).put(ciphertext).array();
            temporary=Files.createTempFile(file.getParent(),".owner-op-",".new");
            try(FileOutputStream out=new FileOutputStream(temporary.toFile())){out.write(raw);out.getFD().sync();}
            Files.move(temporary,file,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);temporary=null;syncDirectory();
        }catch(Exception failure){throw new IOException("Encrypted owner recovery write unavailable");}
        finally{Arrays.fill(clear,(byte)0);if(temporary!=null)Files.deleteIfExists(temporary);}
        Record observed=read();if(!next.same(observed)||!next.state.equals(observed.state))throw new IOException("Owner recovery not verified");
    }
    /** Only when an operator begins a new preview after a matching terminal receipt. */
    public synchronized void settled(Record completed)throws IOException{
        Record prior=read();if(!completed.same(prior)||!completed.state.matches("completed|failed")||!completed.state.equals(prior.state))throw new IOException("Owner recovery mismatch");
        Files.delete(file);syncDirectory();
        if(Files.exists(file,LinkOption.NOFOLLOW_LINKS))throw new IOException("Owner recovery not settled");
    }
}
