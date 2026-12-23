package lfc.owner.android.api;

import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.InputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.net.Proxy;
import java.net.URI;
import java.security.KeyStore;
import java.security.cert.CertificateFactory;
import java.util.Base64;
import java.util.Map;
import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.SSLContext;
import javax.net.ssl.TrustManagerFactory;

/** Exact native-owner Android scope and explicit synthetic loopback trust only. */
final class OwnerTransport implements OwnerPost {
    private final URI origin;
    private final SSLContext tls;
    private final String base;
    private final java.util.function.BooleanSupplier valid;
    OwnerTransport(String origin,String org,String event,String device,String ca)throws Exception{this(origin,org,event,device,ca,false,()->true);}
    OwnerTransport(String origin,String org,String event,String device,String ca,boolean lan,java.util.function.BooleanSupplier valid)throws Exception{
        if(valid==null)throw new IllegalArgumentException("Owner profile lifetime required");this.valid=valid;
        this.origin=new URI(origin);
        if(!"https".equals(this.origin.getScheme())||!(lan?lfc.bench.BenchProfile.privateIPv4(this.origin.getHost()):"127.0.0.1".equals(this.origin.getHost()))||this.origin.getPort()<1||this.origin.getPort()>65535||
            this.origin.getRawUserInfo()!=null||this.origin.getRawQuery()!=null||this.origin.getRawFragment()!=null||!this.origin.getPath().isEmpty())
            throw new IllegalArgumentException("Test HTTPS origin required");
        base="/owner/v1/android/orgs/"+id(org)+"/events/"+id(event)+"/devices/"+id(device)+"/";
        if(ca==null||ca.length()>24000)throw new IllegalArgumentException("Invalid test CA");
        KeyStore ks=KeyStore.getInstance(KeyStore.getDefaultType());ks.load(null,null);
        try(ByteArrayInputStream in=new ByteArrayInputStream(Base64.getDecoder().decode(ca))){
            ks.setCertificateEntry("fixture",CertificateFactory.getInstance("X.509").generateCertificate(in));
        }
        TrustManagerFactory tm=TrustManagerFactory.getInstance(TrustManagerFactory.getDefaultAlgorithm());tm.init(ks);
        tls=SSLContext.getInstance("TLS");tls.init(null,tm.getTrustManagers(),null);
    }
    static String id(String value){
        if(value==null||!value.matches("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}"))throw new IllegalArgumentException("Invalid fixture identifier");
        return value;
    }
    static String proof(String value){
        if(value==null||!value.matches("[!-~]{1,4096}"))throw new IllegalArgumentException("Invalid test proof");return value;
    }
    @SuppressWarnings("unchecked")
    public Map<String,Object> post(String command,String proof,Map<String,Object> data)throws IOException{
        if(!command.matches("enroll|session-open|session-status|step-up|session-close|revoke|targets-list|target-status|server-preview|server-approve|server-execute|server-diagnostics|server-config-preview|app-status|app-preview|app-approve|app-execute|db-status|db-preview|db-approve|db-execute|summary-status|update-status"))throw new IllegalArgumentException("Unknown owner command");
        if(!valid.getAsBoolean())throw new IOException("Owner bench profile expired");
        byte[] body=CanonicalRequest.encode(data);HttpsURLConnection conn=(HttpsURLConnection)origin.resolve(base+command).toURL().openConnection(Proxy.NO_PROXY);
        conn.setSSLSocketFactory(tls.getSocketFactory());conn.setInstanceFollowRedirects(false);conn.setConnectTimeout(3000);conn.setReadTimeout(5000);conn.setUseCaches(false);
        conn.setRequestProperty("Accept","application/json");
        try{
            conn.setRequestMethod("POST");conn.setDoOutput(true);conn.setRequestProperty("Authorization","Bearer "+proof(proof));conn.setRequestProperty("Content-Type","application/json");
            conn.setFixedLengthStreamingMode(body.length);try(OutputStream out=conn.getOutputStream()){out.write(body);}
            if(conn.getResponseCode()!=200||!"application/json".equals(conn.getContentType()))throw new IOException("Owner request denied or unavailable");
            try(InputStream stream=conn.getInputStream();ByteArrayOutputStream result=new ByteArrayOutputStream()){
                byte[] buffer=new byte[4096];int n;while((n=stream.read(buffer))!=-1){if(result.size()+n>262144)throw new IOException("Owner response too large");result.write(buffer,0,n);}
                Object parsed=Json.parse(result.toByteArray());if(!(parsed instanceof Map))throw new IOException("Invalid owner response");return (Map<String,Object>)parsed;
            }
        }catch(IllegalArgumentException malformed){throw new IOException("Invalid owner response");}
        finally{conn.disconnect();java.util.Arrays.fill(body,(byte)0);}
    }
}
