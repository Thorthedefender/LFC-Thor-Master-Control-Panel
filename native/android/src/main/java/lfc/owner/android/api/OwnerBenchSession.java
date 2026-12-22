package lfc.owner.android.api;

import java.util.function.LongSupplier;
import lfc.bench.BenchProfile;

/** Immutable, owner-only test profile with latched wall/monotonic lifetime. */
public final class OwnerBenchSession {
    private final BenchProfile profile;
    private final LongSupplier wall,elapsed;
    private final long beginElapsed,deadline,fixtureStart;
    private long lastWall,lastElapsed;
    private boolean invalid;
    public OwnerBenchSession(BenchProfile p,LongSupplier w,LongSupplier e)throws Exception{
        if(p==null||w==null||e==null||!"owner-android".equals(p.audience()))throw new IllegalArgumentException("Owner Android test profile required");
        profile=p;wall=w;elapsed=e;lastWall=w.getAsLong();lastElapsed=e.getAsLong();beginElapsed=lastElapsed;
        fixtureStart=p.fixtureClock(lastWall);deadline=Math.addExact(beginElapsed,Math.multiplyExact(p.expiresEpoch()-lastWall,1000L));
        if(!active())throw new IllegalArgumentException("Expired owner profile");
    }
    public synchronized boolean active(){
        if(invalid)return false;long w=wall.getAsLong(),e=elapsed.getAsLong();
        if(w<lastWall||w>=profile.expiresEpoch()||e<lastElapsed||e>=deadline){invalid=true;return false;}
        lastWall=w;lastElapsed=e;return true;
    }
    public BenchProfile profile(){if(!active())throw new IllegalStateException("Owner test profile expired");return profile;}
    public long clock(){if(!active())throw new IllegalStateException("Owner test profile expired");return fixtureStart+(elapsed.getAsLong()-beginElapsed)/1000L;}
}
