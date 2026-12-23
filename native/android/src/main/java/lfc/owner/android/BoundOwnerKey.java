package lfc.owner.android;

import android.content.Context;
import android.content.SharedPreferences;
import android.security.keystore.KeyGenParameterSpec;
import android.security.keystore.KeyProperties;
import java.security.KeyStore;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.UUID;
import java.net.InetAddress;
import java.net.Inet6Address;

/** Device-generated AndroidKeyStore signing key. Never exports private key bytes. */
final class BoundOwnerKey {
    private final Context context;
    private final String device,alias;
    private BoundOwnerKey(Context context,String device){
        if(device==null||!device.matches("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"))
            throw new IllegalArgumentException("Invalid device ID.");
        this.context=context.getApplicationContext();this.device=device;alias="lfc-owner-ecdsa-test-"+device;
    }
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences("lfc-owner-bound-device-test",Context.MODE_PRIVATE);}
    private static KeyStore keys()throws Exception{KeyStore store=KeyStore.getInstance("AndroidKeyStore");store.load(null);return store;}
    static BoundOwnerKey getOrCreate(Context context)throws Exception{
        String existing=prefs(context).getString("device",null);
        if(existing!=null)return load(context,existing);
        String device=UUID.randomUUID().toString();BoundOwnerKey binding=new BoundOwnerKey(context,device);
        KeyStore store=keys();
        if(store.containsAlias(binding.alias))throw new IllegalStateException("Key collision.");
        KeyPairGenerator generator=KeyPairGenerator.getInstance(KeyProperties.KEY_ALGORITHM_EC,"AndroidKeyStore");
        generator.initialize(new KeyGenParameterSpec.Builder(binding.alias,KeyProperties.PURPOSE_SIGN|KeyProperties.PURPOSE_VERIFY)
            .setAlgorithmParameterSpec(new ECGenParameterSpec("secp256r1"))
            .setDigests(KeyProperties.DIGEST_SHA256).build());
        generator.generateKeyPair();
        if(!prefs(context).edit().putString("device",device).commit())throw new IllegalStateException("Device record unavailable.");
        return load(context,device);
    }
    static BoundOwnerKey load(Context context,String device)throws Exception{
        if(!device.equals(prefs(context).getString("device",null)))throw new IllegalStateException("Approved local device ID mismatch.");
        BoundOwnerKey k=new BoundOwnerKey(context,device);k.entry();return k;
    }
    private KeyStore.PrivateKeyEntry entry()throws Exception{
        KeyStore.Entry raw=keys().getEntry(alias,null);
        if(!(raw instanceof KeyStore.PrivateKeyEntry))throw new IllegalStateException("Device signing key unavailable; preserve enrollment.");
        KeyStore.PrivateKeyEntry key=(KeyStore.PrivateKeyEntry)raw;
        if(key.getPrivateKey().getEncoded()!=null)throw new IllegalStateException("Exportable signing key denied.");
        return key;
    }
    String device(){return device;}
    PublicKey publicKey()throws Exception{return entry().getCertificate().getPublicKey();}
    PrivateKey privateKey()throws Exception{return entry().getPrivateKey();}
    String fingerprint()throws Exception{
        byte[] d=MessageDigest.getInstance("SHA-256").digest(publicKey().getEncoded());
        StringBuilder s=new StringBuilder();for(byte b:d){int v=b&255;s.append("0123456789abcdef".charAt(v>>4)).append("0123456789abcdef".charAt(v&15));}return s.toString();
    }
    String record(String ipv6)throws Exception{
        if(ipv6==null||!ipv6.matches("[a-f0-9:]{2,39}")||!ipv6.contains(":"))
            throw new IllegalArgumentException("Enter the device's actual local ULA IPv6.");
        InetAddress address=InetAddress.getByName(ipv6);if(!(address instanceof Inet6Address)||(address.getAddress()[0]&0xfe)!=0xfc)
            throw new IllegalArgumentException("Enter the device's actual local ULA IPv6.");
        return "{\"client\":\"android\",\"device_id\":\""+device+"\",\"ipv6\":\""+ipv6+"\",\"spki_b64\":\""+
            Base64.getEncoder().encodeToString(publicKey().getEncoded())+"\"}";
    }
}
