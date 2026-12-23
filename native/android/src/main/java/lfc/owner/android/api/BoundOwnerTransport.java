package lfc.owner.android.api;

import lfc.connector.OwnerDeviceProof;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.Inet6Address;
import java.net.Proxy;
import java.net.URI;
import java.security.KeyStore;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.PublicKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.util.Base64;
import java.util.Map;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** Explicit registered ULA test endpoint; pinned CA plus native HTTPS verification. */
public final class BoundOwnerTransport implements OwnerPost {
    private static final String AUDIENCE="lfc-owner-android-api";
    private final URI origin;
    private final SSLContext tls;
    private final String org,event,device,peer,fingerprint;
    private final PublicKey publicKey;
    private final PrivateKey privateKey;
    private final java.util.function.BooleanSupplier valid;

    public BoundOwnerTransport(String origin,String org,String event,String device,String approvedPeer,
            String caBase64,String independentCaSha256,String approvedKeySha256,PublicKey publicKey,
            PrivateKey privateKey,java.util.function.BooleanSupplier valid)throws Exception{
        this(origin,org,event,device,approvedPeer,caBase64,independentCaSha256,approvedKeySha256,publicKey,privateKey,valid,false);
    }
    // Literal ::1 exists only for the portable negative transport fixture, never exposed in the app.
    BoundOwnerTransport(String endpoint,String org,String event,String device,String approvedPeer,
            String caBase64,String independentCaSha256,String approvedKeySha256,PublicKey publicKey,
            PrivateKey privateKey,java.util.function.BooleanSupplier valid,boolean loopbackTest)throws Exception{
        this.origin=new URI(endpoint);
        String host=origin.getHost();
        if(host!=null&&host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
        if(!"https".equals(origin.getScheme())||host==null||!(ula(host)||(loopbackTest&&"::1".equals(host)))||
                origin.getPort()<1||origin.getPort()>65535||origin.getRawUserInfo()!=null||origin.getRawQuery()!=null||
                origin.getRawFragment()!=null||!origin.getRawPath().isEmpty()||!ula(approvedPeer)||valid==null||
                publicKey==null||privateKey==null||!hex(independentCaSha256)||!hex(approvedKeySha256))
            throw new IllegalArgumentException("Registered IPv6 HTTPS connection required.");
        this.org=OwnerTransport.id(org);this.event=OwnerTransport.id(event);this.device=OwnerTransport.id(device);
        this.peer=approvedPeer;this.fingerprint=approvedKeySha256;this.publicKey=publicKey;this.privateKey=privateKey;this.valid=valid;
        if(!sha256(publicKey.getEncoded()).equals(fingerprint))throw new IllegalArgumentException("Local device public key mismatch.");
        byte[] raw=decode(caBase64,16384);
        X509Certificate cert=(X509Certificate)CertificateFactory.getInstance("X.509").generateCertificate(new ByteArrayInputStream(raw));
        cert.checkValidity();
        if(!sha256(cert.getEncoded()).equals(independentCaSha256))throw new IllegalArgumentException("Independent CA fingerprint mismatch.");
        KeyStore store=KeyStore.getInstance(KeyStore.getDefaultType());store.load(null,null);store.setCertificateEntry("approved",cert);
        TrustManagerFactory manager=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());manager.init(store);
        tls=SSLContext.getInstance("TLSv1.3");tls.init(null,manager.getTrustManagers(),null);
    }
    public String org(){return org;}public String event(){return event;}public String device(){return device;}
    static boolean ula(String value)throws Exception{
        if(value==null||!value.matches("[a-f0-9:]{2,39}")||!value.contains(":"))return false;
        InetAddress address=InetAddress.getByName(value);
        return address instanceof Inet6Address&&((address.getAddress()[0]&0xfe)==0xfc);
    }
    static boolean hex(String v){return v!=null&&v.matches("[a-f0-9]{64}");}
    static String sha256(byte[] raw)throws Exception{
        byte[] dig=MessageDigest.getInstance("SHA-256").digest(raw);StringBuilder s=new StringBuilder();
        for(byte b:dig){int v=b&255;s.append("0123456789abcdef".charAt(v>>4)).append("0123456789abcdef".charAt(v&15));}
        return s.toString();
    }
    static byte[] decode(String value,int max){
        if(value==null||value.length()>4*((max+2)/3))throw new IllegalArgumentException("Invalid public envelope.");
        byte[] raw=Base64.getDecoder().decode(value);
        if(raw.length<1||raw.length>max||!Base64.getEncoder().encodeToString(raw).equals(value))throw new IllegalArgumentException("Invalid public envelope.");
        return raw;
    }
    @SuppressWarnings("unchecked")
    private Map<String,Object> request(String path,String proof,byte[] raw,String challenge,String signature)throws IOException{
        if(!valid.getAsBoolean())throw new IOException("Owner connection expired.");
        HttpsURLConnection c=(HttpsURLConnection)origin.resolve(path).toURL().openConnection(Proxy.NO_PROXY);
        c.setSSLSocketFactory(new Tls13SocketFactory(tls.getSocketFactory()));c.setInstanceFollowRedirects(false);
        c.setConnectTimeout(3000);c.setReadTimeout(5000);c.setUseCaches(false);
        try{
            c.setRequestMethod("POST");c.setDoOutput(true);
            c.setRequestProperty("Authorization","Bearer "+OwnerTransport.proof(proof));
            c.setRequestProperty("Content-Type","application/json");c.setRequestProperty("Accept","application/json");
            if(challenge!=null){c.setRequestProperty("X-LFC-Challenge-ID",challenge);c.setRequestProperty("X-LFC-Signature",signature);}
            c.setFixedLengthStreamingMode(raw.length);try(OutputStream out=c.getOutputStream()){out.write(raw);}
            if(c.getResponseCode()!=200||!"application/json".equals(c.getContentType()))throw new IOException("Verified owner request denied.");
            try(InputStream in=c.getInputStream();ByteArrayOutputStream out=new ByteArrayOutputStream()){
                byte[] buffer=new byte[4096];int n;
                while((n=in.read(buffer))!=-1){if(out.size()+n>262144)throw new IOException("Owner response too large.");out.write(buffer,0,n);}
                Object parsed=Json.parse(out.toByteArray());if(!(parsed instanceof Map))throw new IOException("Invalid owner response.");
                return (Map<String,Object>)parsed;
            }
        }catch(IllegalArgumentException invalid){throw new IOException("Invalid owner response.",invalid);}
        finally{c.disconnect();}
    }
    @Override public Map<String,Object> post(String command,String proof,Map<String,Object> data)throws IOException{
        byte[] body=CanonicalRequest.encode(data),envelope=null;
        try{
            String path="/owner/v1/android/orgs/"+org+"/events/"+event+"/devices/"+device+"/"+command;
            // Prevalidate the exact local route before any network request.
            OwnerDeviceProof.requestDigest(path,body,AUDIENCE,device);
            envelope=("{\"body_b64\":\""+Base64.getEncoder().encodeToString(body)+"\",\"path\":\""+path+"\"}").getBytes(java.nio.charset.StandardCharsets.US_ASCII);
            Map<String,Object> challenge=request("/owner-device/v1/challenge",proof,envelope,null,null);
            if(challenge.size()!=2||!(challenge.get("challenge_id") instanceof String)||!(challenge.get("message_b64") instanceof String))
                throw new IOException("Invalid owner challenge response.");
            String id=(String)challenge.get("challenge_id");
            byte[] exact=decode((String)challenge.get("message_b64"),2048);
            byte[] signature=OwnerDeviceProof.signVerified(id,exact,AUDIENCE,device,peer,fingerprint,proof,path,body,publicKey,privateKey);
            return request(path,proof,body,id,Base64.getEncoder().encodeToString(signature));
        }catch(IOException ex){throw ex;}
        catch(Exception ex){throw new IOException("Owner IPv6/device proof rejected.",ex);}
        finally{java.util.Arrays.fill(body,(byte)0);if(envelope!=null)java.util.Arrays.fill(envelope,(byte)0);}
    }
}
