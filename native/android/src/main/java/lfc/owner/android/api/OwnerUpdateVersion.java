package lfc.owner.android.api;

import lfc.update.NativeOffer;

/** Read-only owner APK version-label comparison; never grants staging or installation. */
public final class OwnerUpdateVersion {
    private OwnerUpdateVersion(){}
    private static final String UNAVAILABLE="No verified current owner TEST offer. No installation.";
    private static long code(String label){
        if(label==null||!label.matches("0\\.1\\.0-dev\\.(0|[1-9][0-9]{0,5})"))return -1;
        return Long.parseLong(label.substring(label.lastIndexOf('.')+1));
    }
    public static String describe(NativeOffer.Verified r,String installed,long fullCode,long now){
        if(r==null||r.installAllowed()||now<1||now>=r.expiresEpoch||code(r.version)<0||
            (!"current".equals(r.status)&&!"update-available-test-only".equals(r.status)))return UNAVAILABLE;
        String detail="Synthetic fixture baseline: dev.0\nVerified owner TEST offer: "+r.version+"\nSequence: "+r.sequence+"\nObserved: "+java.time.Instant.ofEpochSecond(now)+"\nOffer expires: "+java.time.Instant.ofEpochSecond(r.expiresEpoch)+"\nNo installation.";
        if(fullCode<=0||code(installed)!=fullCode)return detail+"\nInstalled version could not be verified.";
        long latest=code(r.version);
        detail+="\nInstalled app: "+installed;
        if(latest<fullCode)return detail+"\nOlder version label; do not update.";
        if(latest==fullCode)return detail+"\nSame version label; APK identity and signer not compared.";
        if(!"update-available-test-only".equals(r.status))return detail+"\nNo verified newer offer.";
        return detail+"\nNewer version label only; APK and Android signing eligibility not verified.";
    }
}
