package lfc.owner.android;
import android.os.SystemClock;
import android.content.Context;
import lfc.owner.android.api.BoundOwnerProfile;
import lfc.owner.android.api.BoundOwnerTransport;
import lfc.bench.BenchProfile;
import lfc.update.NativeOfferSource;
import lfc.update.NativeOffer;
import lfc.owner.android.api.OwnerBenchSession;
import lfc.owner.android.api.OwnerClient;

/** Process-local verified owner profile; never converts a staff or attendee proof. */
final class RuntimeOwnerBench {
    private static volatile OwnerBenchSession selected;
    private static volatile BoundSelection bound;
    private static final class BoundSelection{
        final BoundOwnerProfile p;final BoundOwnerKey key;final long deadline;
        BoundSelection(BoundOwnerProfile p,BoundOwnerKey key){this.p=p;this.key=key;deadline=SystemClock.elapsedRealtime()+Math.max(0,p.expires-System.currentTimeMillis()/1000L)*1000L;}
        boolean active(){long now=System.currentTimeMillis()/1000L;return now>=p.issued&&now<p.expires&&SystemClock.elapsedRealtime()<deadline;}
        BoundOwnerTransport transport(java.util.function.BooleanSupplier valid)throws Exception{
            return new BoundOwnerTransport(p.origin,p.org,p.event,p.device,p.peer,p.ca,p.caSha256,p.keySha256,key.publicKey(),key.privateKey(),valid);
        }
    }
    static void selectBound(Context context,String raw,String fingerprint)throws Exception{
        BoundOwnerProfile p=BoundOwnerProfile.parse(raw,fingerprint,System.currentTimeMillis()/1000L);
        BoundOwnerKey key=BoundOwnerKey.load(context,p.device);
        if(!key.fingerprint().equals(p.keySha256))throw new IllegalArgumentException("Approved device key mismatch.");
        BoundSelection next=new BoundSelection(p,key);next.transport(next::active);selected=null;bound=next;
    }
    private static BoundSelection boundSelection(){BoundSelection b=bound;if(b!=null&&!b.active())throw new IllegalStateException("Bound owner profile expired");return b;}

    static void select(byte[] raw,String fingerprint)throws Exception{
        BenchProfile p=BenchProfile.verify(raw,"owner-android",fingerprint,System.currentTimeMillis()/1000L);
        bound=null;selected=new OwnerBenchSession(p,()->System.currentTimeMillis()/1000L,()->SystemClock.elapsedRealtime());
    }
    static void clear(){selected=null;bound=null;}
    static boolean hasSelection(){return selected!=null||bound!=null;}
    static OwnerBenchSession current(){OwnerBenchSession s=selected;return s!=null&&s.active()?s:null;}
    static boolean enabled(){return bound!=null?bound.active():current()!=null||(selected==null&&FixtureConfig.enabled());}
    private static OwnerBenchSession selection(){OwnerBenchSession s=selected;if(s!=null&&!s.active())throw new IllegalStateException("Owner profile expired");return s;}
    static String origin()throws Exception{BoundSelection b=boundSelection();if(b!=null)return b.p.origin;OwnerBenchSession s=selection();return s==null?FixtureConfig.ORIGIN:s.profile().origin("port_owner");}
    static String org(){BoundSelection b=boundSelection();if(b!=null)return b.p.org;OwnerBenchSession s=selection();return s==null?FixtureConfig.ORG:s.profile().org();}
    static String event(){BoundSelection b=boundSelection();if(b!=null)return b.p.event;OwnerBenchSession s=selection();return s==null?FixtureConfig.EVENT:s.profile().event();}
    static String ca(){BoundSelection b=boundSelection();if(b!=null)return b.p.ca;OwnerBenchSession s=selection();return s==null?FixtureConfig.CA:s.profile().certificateBase64();}
    static String device(){BoundSelection b=boundSelection();if(b!=null)return b.p.device;OwnerBenchSession s=selection();return s==null?null:s.profile().device();}
    static String update(OwnerBenchSession captured,boolean stage,java.nio.file.Path root,String installedVersion,long installedCode)throws Exception{
        if(bound!=null)return "No signed native update offer in this bound owner test fixture.";
        if(captured==null){
            if(selected!=null||!FixtureUpdateConfig.enabled())return "No approved test update channel configured.";
            return stage?FixtureUpdateConfig.stage(root):FixtureUpdateConfig.check();
        }
        if(captured!=selected||!captured.active()||!captured.profile().hasUpdate())return "Imported profile has no current signed update offer. Import a fresh v2 test profile.";
        NativeOfferSource source=new NativeOfferSource(captured.profile(),()->captured==selected&&captured.active()&&!Thread.currentThread().isInterrupted());
        if(stage){NativeOfferSource.StageResult r=source.stageBound(root);
            return "Synthetic fixture baseline: dev.0\nStaging: "+r.status+"\nArtifact: "+r.name+"\nVersion: "+r.version+"\nNo installation.";}
        NativeOffer.Verified r=source.checkBound();
        if(captured!=selected||!captured.active())return "No verified current owner TEST offer. No installation.";
        return lfc.owner.android.api.OwnerUpdateVersion.describe(r,installedVersion,installedCode,System.currentTimeMillis()/1000L);
    }
    static OwnerClient client(String device,String proof)throws Exception{
        BoundSelection b=boundSelection();if(b!=null){if(!b.p.device.equals(device))throw new IllegalArgumentException("Bound owner device mismatch");return new OwnerClient(b.transport(()->b==bound&&b.active()),proof,()->System.currentTimeMillis()/1000L);}
        OwnerBenchSession s=selection();if(s==null)return new OwnerClient(FixtureConfig.ORIGIN,FixtureConfig.ORG,FixtureConfig.EVENT,device,FixtureConfig.CA,proof,()->System.currentTimeMillis()/1000L);
        if(!s.profile().device().equals(device))throw new IllegalArgumentException("Owner profile device mismatch");
        return new OwnerClient(s,()->s==selected&&s.active(),proof);
    }
}
