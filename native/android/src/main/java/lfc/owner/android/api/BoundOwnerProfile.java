package lfc.owner.android.api;

import java.util.Map;
import java.nio.charset.StandardCharsets;

/** Public, expiring owner device configuration. Independent CA and local key verified by transport. */
public final class BoundOwnerProfile {
    public final String origin,org,event,device,peer,ca,caSha256,keySha256;
    public final long issued,expires;
    private BoundOwnerProfile(Map<?,?> fields,String independentlyApproved,long now)throws Exception{
        if(fields.size()!=12||!(Long.valueOf(1).equals(fields.get("schema_version")))||
                !"synthetic-owner-device".equals(fields.get("profile")))throw new IllegalArgumentException("Invalid bound profile.");
        origin=text(fields,"origin");org=OwnerTransport.id(text(fields,"org"));event=OwnerTransport.id(text(fields,"event"));
        device=OwnerTransport.id(text(fields,"device"));peer=text(fields,"approved_ipv6");ca=text(fields,"ca_b64");
        caSha256=text(fields,"ca_sha256");keySha256=text(fields,"spki_sha256");
        if(!BoundOwnerTransport.hex(caSha256)||!caSha256.equals(independentlyApproved)||!BoundOwnerTransport.hex(keySha256)||
                !BoundOwnerTransport.ula(peer)||!BoundOwnerTransport.sha256(BoundOwnerTransport.decode(ca,16384)).equals(caSha256))
            throw new IllegalArgumentException("Independent CA or device profile mismatch.");
        if(!(fields.get("issued_at_epoch") instanceof Long)||!(fields.get("expires_at_epoch") instanceof Long))
            throw new IllegalArgumentException("Invalid profile lifetime.");
        issued=(Long)fields.get("issued_at_epoch");expires=(Long)fields.get("expires_at_epoch");
        if(issued<=0||now<issued||now>=expires||expires-issued>900)throw new IllegalArgumentException("Profile expired.");
    }
    private static String text(Map<?,?> row,String key){
        Object value=row.get(key);if(!(value instanceof String))throw new IllegalArgumentException("Missing profile field.");
        return (String)value;
    }
    public static BoundOwnerProfile parse(String input,String fingerprint,long now)throws Exception{
        if(input==null||input.length()>32768)throw new IllegalArgumentException("Profile size invalid.");
        Object raw=Json.parse(input.getBytes(StandardCharsets.UTF_8));
        if(!(raw instanceof Map))throw new IllegalArgumentException("Invalid bound profile.");
        return new BoundOwnerProfile((Map<?,?>)raw,fingerprint,now);
    }
}
