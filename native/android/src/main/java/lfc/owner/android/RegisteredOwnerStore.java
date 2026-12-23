package lfc.owner.android;

import android.content.Context;
import android.content.SharedPreferences;
import lfc.owner.android.api.RegisteredOwnerProfile;
import lfc.owner.android.api.BoundOwnerTransport;

/** Only independently approved PUBLIC connection configuration is retained. */
final class RegisteredOwnerStore {
    private RegisteredOwnerStore(){}
    private static SharedPreferences prefs(Context c){return c.getSharedPreferences("lfc-owner-registered-public-test",Context.MODE_PRIVATE);}
    static boolean configured(Context c){return prefs(c).contains("profile");}
    static final class Selection {
        final RegisteredOwnerProfile profile;
        final BoundOwnerKey key;
        Selection(Context context,String raw,String ca,String pin)throws Exception{
            profile=RegisteredOwnerProfile.parse(raw,ca,pin);
            key=BoundOwnerKey.load(context,profile.device);
            if(!key.fingerprint().equals(profile.keySha256))throw new IllegalArgumentException("Registered device key mismatch.");
            transport(()->true); // validate pinned TLS identity, no connection
        }
        BoundOwnerTransport transport(java.util.function.BooleanSupplier valid)throws Exception{
            return new BoundOwnerTransport(profile.origin,profile.org,profile.event,profile.device,profile.peer,
                profile.ca,profile.caSha256,profile.keySha256,key.publicKey(),key.privateKey(),valid);
        }
    }
    static void save(Context c,String raw,String ca,String pin)throws Exception{
        new Selection(c,raw,ca,pin);
        if(!prefs(c).edit().putString("profile",raw).putString("caPin",ca).putString("profilePin",pin).commit())
            throw new IllegalStateException("Public profile not stored.");
        RuntimeOwnerBench.clear();
    }
    static Selection load(Context c)throws Exception{
        SharedPreferences p=prefs(c);
        return new Selection(c,p.getString("profile",null),p.getString("caPin",null),p.getString("profilePin",null));
    }
    static void forget(Context c)throws Exception{
        if(!prefs(c).edit().clear().commit())throw new IllegalStateException("Public profile not cleared.");
    }
}
