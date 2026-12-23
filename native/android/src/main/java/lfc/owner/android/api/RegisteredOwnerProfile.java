package lfc.owner.android.api;

import java.nio.charset.StandardCharsets;
import java.net.URI;
import java.util.Map;

/** Persistent public trust only. A fresh registered-device login is always required. */
public final class RegisteredOwnerProfile {
    public final String origin,org,event,device,peer,ca,caSha256,keySha256,profileSha256;
    private RegisteredOwnerProfile(Map<?,?> data,String independentCa,String independentProfile)throws Exception{
        if(data.size()!=12||!Long.valueOf(1).equals(data.get("schema_version"))||
           !"registered-owner-test-device".equals(data.get("profile"))||!"android".equals(data.get("client")))
            throw new IllegalArgumentException("Registered Android profile required.");
        origin=text(data,"origin");org=OwnerTransport.id(text(data,"org"));event=OwnerTransport.id(text(data,"event"));
        device=OwnerTransport.id(text(data,"device"));peer=text(data,"approved_ipv6");ca=text(data,"ca_b64");
        URI uri=new URI(origin);String host=uri.getHost();
        if(host!=null&&host.startsWith("[")&&host.endsWith("]"))host=host.substring(1,host.length()-1);
        if(!"https".equals(uri.getScheme())||!BoundOwnerTransport.ula(host)||uri.getPort()<1||uri.getPort()>65535||
           uri.getRawUserInfo()!=null||uri.getRawQuery()!=null||uri.getRawFragment()!=null||!uri.getRawPath().isEmpty())
            throw new IllegalArgumentException("Explicit registered ULA HTTPS origin required.");
        caSha256=text(data,"ca_sha256");keySha256=text(data,"spki_sha256");profileSha256=text(data,"registered_profile_sha256");
        if(!BoundOwnerTransport.ula(peer)||!BoundOwnerTransport.hex(keySha256)||
           !BoundOwnerTransport.hex(caSha256)||!caSha256.equals(independentCa)||
           !BoundOwnerTransport.hex(profileSha256)||!profileSha256.equals(independentProfile)||
           !caSha256.equals(BoundOwnerTransport.sha256(BoundOwnerTransport.decode(ca,16384))))
            throw new IllegalArgumentException("Independent registered owner trust mismatch.");
    }
    private static String text(Map<?,?> value,String name){
        Object item=value.get(name);if(!(item instanceof String))throw new IllegalArgumentException("Missing public owner profile field.");return (String)item;
    }
    public static RegisteredOwnerProfile parse(String raw,String independentCa,String independentProfile)throws Exception{
        if(raw==null||raw.length()>32768)throw new IllegalArgumentException("Profile size denied.");
        Object data=Json.parse(raw.getBytes(StandardCharsets.UTF_8));
        if(!(data instanceof Map))throw new IllegalArgumentException("Registered owner profile denied.");
        return new RegisteredOwnerProfile((Map<?,?>)data,independentCa,independentProfile);
    }
}
