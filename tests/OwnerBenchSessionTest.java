package lfc.owner.android;
import java.nio.file.Files;
import java.nio.file.Paths;
import java.util.concurrent.atomic.AtomicLong;
import lfc.bench.BenchProfile;
import lfc.update.NativeOfferSource;
import lfc.owner.android.api.OwnerBenchSession;
import lfc.owner.android.api.OwnerClient;

public final class OwnerBenchSessionTest {
    private static void require(boolean ok){if(!ok)throw new IllegalStateException("Owner bench invariant failed");}
    public static void main(String[] args)throws Exception{
        long issued=Long.parseLong(args[2]);AtomicLong wall=new AtomicLong(issued),elapsed=new AtomicLong(1000);
        byte[] raw=Files.readAllBytes(Paths.get(args[0]));BenchProfile p=BenchProfile.verify(raw,"owner-android",args[1],issued);
        try{BenchProfile.verify(raw,"owner-windows",args[1],issued);throw new IllegalStateException("Wrong profile audience accepted");}catch(java.security.GeneralSecurityException valid){}
        OwnerBenchSession s=new OwnerBenchSession(p,wall::get,elapsed::get);
        require(s.active()&&s.clock()==1800000000L);
        OwnerClient c=new OwnerClient(s,s::active,"synthetic-proof");
        NativeOfferSource offers=null;
        if(p.hasUpdate()){offers=new NativeOfferSource(p,s::active);require(p.origin("port_update").equals("https://192.168.1.25:17100"));}
        else try{new NativeOfferSource(p,s::active);throw new IllegalStateException("V1 update accepted");}catch(java.security.GeneralSecurityException denied){}

        try{new OwnerClient(p.origin("port_owner"),p.org(),p.event(),p.device(),p.certificateBase64(),"synthetic-proof",s::clock);throw new IllegalStateException("Legacy private host accepted");}
        catch(IllegalArgumentException denied){}
        elapsed.addAndGet(1000);wall.incrementAndGet();require(s.clock()==1800000001L);
        wall.set(issued);require(!s.active());
        if(offers!=null)try{offers.checkBound();throw new IllegalStateException("Expired update request sent");}catch(java.io.IOException denied){require(denied.getMessage().contains("profile expired"));}

        try{c.enroll();throw new IllegalStateException("Expired owner request reached network");}catch(java.io.IOException denied){require(denied.getMessage().equals("Owner bench profile expired"));}
        wall.set(issued+2);elapsed.set(3000);require(!s.active());c.close(false);
        System.out.println("Owner-only signed profile, fixed device/endpoint, legacy private-host denial and latched time expiry verified.");
    }
}
