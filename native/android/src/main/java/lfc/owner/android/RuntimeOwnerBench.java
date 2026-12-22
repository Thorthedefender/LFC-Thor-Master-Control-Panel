package lfc.owner.android;
import android.os.SystemClock;
import lfc.bench.BenchProfile;
import lfc.update.NativeOfferSource;
import lfc.update.NativeOffer;
import lfc.owner.android.api.OwnerBenchSession;
import lfc.owner.android.api.OwnerClient;

/** Process-local verified owner profile; never converts a staff or attendee proof. */
final class RuntimeOwnerBench {
    private static volatile OwnerBenchSession selected;
    static void select(byte[] raw,String fingerprint)throws Exception{
        BenchProfile p=BenchProfile.verify(raw,"owner-android",fingerprint,System.currentTimeMillis()/1000L);
        selected=new OwnerBenchSession(p,()->System.currentTimeMillis()/1000L,()->SystemClock.elapsedRealtime());
    }
    static void clear(){selected=null;}
    static boolean hasSelection(){return selected!=null;}
    static OwnerBenchSession current(){OwnerBenchSession s=selected;return s!=null&&s.active()?s:null;}
    static boolean enabled(){return current()!=null||(selected==null&&FixtureConfig.enabled());}
    private static OwnerBenchSession selection(){OwnerBenchSession s=selected;if(s!=null&&!s.active())throw new IllegalStateException("Owner profile expired");return s;}
    static String origin()throws Exception{OwnerBenchSession s=selection();return s==null?FixtureConfig.ORIGIN:s.profile().origin("port_owner");}
    static String org(){OwnerBenchSession s=selection();return s==null?FixtureConfig.ORG:s.profile().org();}
    static String event(){OwnerBenchSession s=selection();return s==null?FixtureConfig.EVENT:s.profile().event();}
    static String ca(){OwnerBenchSession s=selection();return s==null?FixtureConfig.CA:s.profile().certificateBase64();}
    static String device(){OwnerBenchSession s=selection();return s==null?null:s.profile().device();}
    static String update(OwnerBenchSession captured,boolean stage,java.nio.file.Path root)throws Exception{
        if(captured==null){
            if(selected!=null||!FixtureUpdateConfig.enabled())return "No approved test update channel configured.";
            return stage?FixtureUpdateConfig.stage(root):FixtureUpdateConfig.check();
        }
        if(captured!=selected||!captured.active()||!captured.profile().hasUpdate())return "Imported profile has no current signed update offer. Import a fresh v2 test profile.";
        NativeOfferSource source=new NativeOfferSource(captured.profile(),()->captured==selected&&captured.active()&&!Thread.currentThread().isInterrupted());
        if(stage){NativeOfferSource.StageResult r=source.stageBound(root);
            return "Synthetic fixture baseline: dev.0\nStaging: "+r.status+"\nArtifact: "+r.name+"\nVersion: "+r.version+"\nNo installation.";}
        NativeOffer.Verified r=source.checkBound();
        return "Synthetic fixture baseline: dev.0\nVerified offer: "+r.version+"\n"+r.status+"\nSequence: "+r.sequence+"\nNo installation.";
    }
    static OwnerClient client(String device,String proof)throws Exception{
        OwnerBenchSession s=selection();if(s==null)return new OwnerClient(FixtureConfig.ORIGIN,FixtureConfig.ORG,FixtureConfig.EVENT,device,FixtureConfig.CA,proof,()->System.currentTimeMillis()/1000L);
        if(!s.profile().device().equals(device))throw new IllegalArgumentException("Owner profile device mismatch");
        return new OwnerClient(s,()->s==selected&&s.active(),proof);
    }
}
