package lfc.owner.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.nio.charset.StandardCharsets;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.util.Arrays;
import java.util.Base64;
import java.util.Locale;
import java.util.UUID;
import javax.crypto.Cipher;
import lfc.owner.android.api.OwnerOperationJournal;
import java.nio.file.Files;
import java.nio.file.Path;
import javax.crypto.KeyGenerator;
import javax.crypto.SecretKey;
import javax.crypto.spec.GCMParameterSpec;

/** Optional owner-only encrypted synthetic proof, distinct device ID and non-exportable OS key. */
final class OwnerDeviceVault {
    private final SharedPreferences prefs;
    private final String scope,alias,org,event;
    private final Path operationRoot;
    final String device;
    OwnerDeviceVault(Context context,String origin,String org,String event,String ca)throws Exception{this(context,origin,org,event,ca,null);}
    OwnerDeviceVault(Context context,String origin,String org,String event,String ca,String selected)throws Exception{
        prefs=context.getSharedPreferences("lfc-owner-test-vault",Context.MODE_PRIVATE);this.org=org;this.event=event;operationRoot=context.getFilesDir().toPath().resolve("owner-operation-test");
        scope=hash(origin+"|"+org+"|"+event+"|"+hash(ca)+(selected==null?"":"|"+selected));
        String found=prefs.getString(scope+"-device",null);
        if(found==null){found=selected==null?UUID.randomUUID().toString():selected;if(!prefs.edit().putString(scope+"-device",found).commit())throw new IllegalStateException("Device storage unavailable");}
        UUID.fromString(found);if(selected!=null&&!found.equals(selected))throw new IllegalStateException("Owner profile device mismatch");device=found;alias="lfc-owner-test-"+hash(scope+"|"+device);
    }
    private static String hash(String s)throws Exception{
        byte[] data=MessageDigest.getInstance("SHA-256").digest(s.getBytes(StandardCharsets.UTF_8));
        StringBuilder out=new StringBuilder();for(byte b:data)out.append(String.format(Locale.ROOT,"%02x",b&255));return out.toString();
    }
    private KeyStore keyStore()throws Exception{KeyStore keys=KeyStore.getInstance("AndroidKeyStore");keys.load(null);return keys;}
    private SecretKey key(boolean create)throws Exception{
        KeyStore keys=keyStore();
        if(!keys.containsAlias(alias)){
            if(!create||prefs.contains(scope+"-cipher"))throw new IllegalStateException("Owner key unavailable; forget invalid local proof first.");
            KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(alias,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE).setKeySize(256).setRandomizedEncryptionRequired(true).build());
            generator.generateKey();keys=keyStore();
        }
        return (SecretKey)keys.getKey(alias,null);
    }
    OwnerOperationJournal journal()throws Exception{
        Files.createDirectories(operationRoot);
        String name=hash(scope+"|"+device);Path path=operationRoot.resolve(name+".lfc");
        String operationAlias="lfc-owner-operation-test-"+name;KeyStore keys=keyStore();
        if(!keys.containsAlias(operationAlias)){
            if(Files.exists(path))throw new IllegalStateException("Owner operation key unavailable; preserve pending record.");
            KeyGenerator generator=KeyGenerator.getInstance(KeyProperties.KEY_ALGORITHM_AES,"AndroidKeyStore");
            generator.init(new KeyGenParameterSpec.Builder(operationAlias,KeyProperties.PURPOSE_ENCRYPT|KeyProperties.PURPOSE_DECRYPT)
                .setBlockModes(KeyProperties.BLOCK_MODE_GCM).setEncryptionPaddings(KeyProperties.ENCRYPTION_PADDING_NONE)
                .setKeySize(256).setRandomizedEncryptionRequired(true).build());
            generator.generateKey();keys=keyStore();
        }
        return new OwnerOperationJournal(path,(SecretKey)keys.getKey(operationAlias,null),org,event,device,scope);
    }
    private byte[] aad(){return ("lfc-owner-proof-test|"+scope+"|"+device).getBytes(StandardCharsets.US_ASCII);}
    void save(String proof)throws Exception{
        if(proof==null||!proof.matches("[!-~]{1,4096}"))throw new IllegalArgumentException("Invalid test proof");
        byte[] raw=proof.getBytes(StandardCharsets.US_ASCII);
        try{
            Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.ENCRYPT_MODE,key(true));cipher.updateAAD(aad());
            String sealed=Base64.getEncoder().encodeToString(cipher.doFinal(raw));String iv=Base64.getEncoder().encodeToString(cipher.getIV());
            if(!prefs.edit().putString(scope+"-cipher",sealed).putString(scope+"-iv",iv).commit())throw new IllegalStateException("Encrypted proof not stored");
        }finally{Arrays.fill(raw,(byte)0);}
    }
    String load()throws Exception{
        String encoded=prefs.getString(scope+"-cipher",null),iv=prefs.getString(scope+"-iv",null);
        if(encoded==null||iv==null||encoded.length()>6000||iv.length()>32)throw new IllegalStateException("Owner proof not stored");
        Cipher cipher=Cipher.getInstance("AES/GCM/NoPadding");cipher.init(Cipher.DECRYPT_MODE,key(false),new GCMParameterSpec(128,Base64.getDecoder().decode(iv)));cipher.updateAAD(aad());
        byte[] clear=cipher.doFinal(Base64.getDecoder().decode(encoded));
        try{String proof=new String(clear,StandardCharsets.US_ASCII);if(!proof.matches("[!-~]{1,4096}"))throw new IllegalStateException("Invalid decrypted proof");return proof;}
        finally{Arrays.fill(clear,(byte)0);}
    }
    void forget()throws Exception{
        if(!prefs.edit().remove(scope+"-cipher").remove(scope+"-iv").commit())throw new IllegalStateException("Encrypted proof not removed");
        KeyStore keys=keyStore();if(keys.containsAlias(alias))keys.deleteEntry(alias);
    }
}
