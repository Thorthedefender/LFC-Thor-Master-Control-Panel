package lfc.owner.android.api;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.Paths;
import lfc.update.NativeOffer;

public final class Round4OwnerUpdateVersionTest {
    private static void check(boolean result,String message){if(!result)throw new AssertionError(message);}
    public static void main(String[] args)throws Exception{
        Path root=Paths.get(args[0]);
        byte[] raw=Files.readAllBytes(root.resolve("owner-android.offer.json")),sig=Files.readAllBytes(root.resolve("owner-android.offer.p256")),point=Files.readAllBytes(root.resolve("native-p256-test-public-key.bin"));
        String hostKey="7b7adcdc42710adc91d0188acd180af1e5addede31fc7915d0a720063e9476d3";
        long now=1798652337L;
        String zero=String.format("%064d",0);
        NativeOffer.Verified r=NativeOffer.verifyP256(raw,sig,point,hostKey,"owner-android","bench-fixture-test","linux-x86_64-cpython312","0.1.0-dev.0",zero,1,now);
        check(r.manifestSha256.equals("feffb792a567e99bcb68944796e7d3b02a5c162f70369427dfa5a2911130e26a")&&!r.installAllowed(),"exact historical cohort");
        String newer=OwnerUpdateVersion.describe(r,"0.1.0-dev.9",9,now);
        check(newer.contains("Newer version label only")&&newer.contains("signing eligibility not verified")&&newer.contains("No installation"),"numeric newer");
        check(newer.contains("Observed:")&&newer.contains("Offer expires:"),"snapshot timestamps");
        check(OwnerUpdateVersion.describe(r,"0.1.0-dev.24",24,now).contains("Same version label"),"equal label");
        check(OwnerUpdateVersion.describe(r,"0.1.0-dev.100",100,now).contains("Older version label"),"numeric downgrade");
        for(String invalid:new String[]{null,"0.1.0-dev.024","0.2.0-dev.24","0.1.0-dev.0"}){
            check(OwnerUpdateVersion.describe(r,invalid,24,now).contains("could not be verified"),"invalid metadata");
        }
        check(OwnerUpdateVersion.describe(r,"0.1.0-dev.24",23,now).contains("could not be verified"),"version code mismatch");
        check(OwnerUpdateVersion.describe(r,"0.1.0-dev.24",4294967320L,now).contains("could not be verified"),"full long code");
        check(OwnerUpdateVersion.describe(r,"0.1.0-dev.23",23,r.expiresEpoch).contains("No verified current"),"expired at boundary");
        check(OwnerUpdateVersion.describe(null,"0.1.0-dev.23",23,now).contains("No verified current"),"unavailable");
        try{NativeOffer.verifyP256(raw,sig,point,hostKey,"attendee-staff-android","bench-fixture-test","linux-x86_64-cpython312","0.1.0-dev.0",zero,1,now);throw new AssertionError("wrong lane");}catch(java.security.GeneralSecurityException denied){}
        System.out.println("14 owner signed TEST version-label checks passed (historical receipt only)");
    }
}
