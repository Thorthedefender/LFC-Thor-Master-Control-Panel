package lfc.owner.android;

import android.app.Activity;
import android.graphics.Typeface;
import android.os.Handler;
import android.os.Looper;
import android.os.SystemClock;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.widget.Button;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.TextView;
import java.util.Arrays;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import lfc.owner.android.api.BoundOwnerTransport;
import lfc.owner.android.api.OwnerClient;

/** Registered mode deliberately has no management, operation or update-install controls. */
final class RegisteredOwnerPanel {
    private final Activity activity;
    private final LinearLayout container;
    private final RegisteredOwnerStore.Selection selection;
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler timer=new Handler(Looper.getMainLooper());
    private final EditText password,otp;
    private final Button login,refresh,signout,forget;
    private final TextView status;
    private volatile boolean active=true,connected;
    private boolean busy;
    private volatile long expires=Long.MAX_VALUE;
    private OwnerClient client; // worker thread only
    private final Runnable expiry=new Runnable(){public void run(){
        if(!active)return;
        if(connected&&!busy&&SystemClock.elapsedRealtime()>=expires){signOut("Owner session expired. Sign in again with fresh MFA.");}
        timer.postDelayed(this,1000);
    }};
    RegisteredOwnerPanel(Activity a,LinearLayout parent,RegisteredOwnerStore.Selection s,Runnable returnToProfiles){
        activity=a;container=parent;selection=s;
        TextView label=text("Registered owner status",22);label.setTypeface(null,Typeface.BOLD);
        text("Persistent public trust • test host • read-only",16);
        text("Approved device "+s.profile.device+"\n"+s.profile.origin,14);
        password=input("Owner test password",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD,256);
        otp=input("Fresh 6-digit authenticator code",InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD,6);
        login=button("Sign in");refresh=button("Refresh test bench status");signout=button("Sign out");forget=button("Forget saved public profile");
        status=text("Saved public trust is verified. No credentials are stored.",16);status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        login.setOnClickListener(v->login());refresh.setOnClickListener(v->refresh());signout.setOnClickListener(v->signOut("Owner session closed."));
        forget.setOnClickListener(v->{if(busy||connected)return;try{RegisteredOwnerStore.forget(activity);close();returnToProfiles.run();}catch(Exception denied){status.setText("Public profile could not be cleared.");}});
        controls();timer.postDelayed(expiry,1000);
    }
    private TextView text(String value,int size){TextView t=new TextView(activity);t.setText(value);t.setTextSize(size);t.setSaveEnabled(false);container.addView(t);return t;}
    private Button button(String name){Button b=new Button(activity);b.setText(name);b.setAllCaps(false);b.setMinHeight((int)(48*activity.getResources().getDisplayMetrics().density+.5f));container.addView(b);return b;}
    private EditText input(String label,int type,int limit){EditText e=new EditText(activity);e.setHint(label);e.setContentDescription(label);e.setSingleLine(true);e.setInputType(type);
        e.setSaveEnabled(false);e.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);e.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);
        e.setFilters(new InputFilter[]{new InputFilter.LengthFilter(limit)});container.addView(e);return e;}
    private void controls(){
        password.setVisibility(connected?View.GONE:View.VISIBLE);otp.setVisibility(password.getVisibility());login.setVisibility(password.getVisibility());forget.setVisibility(password.getVisibility());
        refresh.setVisibility(connected?View.VISIBLE:View.GONE);signout.setVisibility(refresh.getVisibility());
        for(View v:new View[]{password,otp,login,refresh,signout,forget})v.setEnabled(active&&!busy);
    }
    private void show(String value,boolean signed){if(!active)return;busy=false;connected=signed;status.setText(value);controls();}
    private void login(){
        if(!active||busy||connected)return;
        char[] secret=new char[password.length()];password.getText().getChars(0,password.length(),secret,0);
        String code=otp.getText().toString();password.setText("");otp.setText("");
        if(secret.length<15||!code.matches("[0-9]{6}")){Arrays.fill(secret,'\0');status.setText("Enter the owner test password and a fresh six-digit code.");return;}
        expires=Long.MAX_VALUE;busy=true;controls();status.setText("Verifying registered device and fresh MFA…");
        worker.execute(()->{
            OwnerClient next=null;String result="Login denied, expired or unavailable. Use fresh MFA and confirm the approved test bench.";boolean ok=false;
            try{
                if(!active)return;
                BoundOwnerTransport transport=selection.transport(()->active&&SystemClock.elapsedRealtime()<expires);
                java.util.function.LongSupplier wall=()->System.currentTimeMillis()/1000L;
                BoundOwnerTransport.RegisteredAccess access=transport.registeredLogin(selection.profile.profileSha256,secret,code,wall);
                expires=SystemClock.elapsedRealtime()+Math.max(0,access.expiresAt-wall.getAsLong())*1000L;
                next=new OwnerClient(transport,access.token,wall);
                next.enroll();next.open();
                if(!next.registeredStatusOnly()||next.boundLevel0()||!active)throw new IllegalStateException("Read-only scope not verified.");
                client=next;next=null;ok=true;result="Verified registered owner. Read-only test bench status is available.";
            }catch(Exception denied){if(next!=null)next.close(false);}
            finally{Arrays.fill(secret,'\0');}
            final String answer=result;final boolean signed=ok;activity.runOnUiThread(()->show(answer,signed));
        });
    }
    private void refresh(){
        if(!active||busy||!connected)return;busy=true;controls();status.setText("Reading approved test bench status…");
        worker.execute(()->{
            String result;boolean ok=false;
            try{if(!active||client==null||!client.active()||SystemClock.elapsedRealtime()>=expires)throw new IllegalStateException();
                client.status();result=client.updateStatus();ok=true;}
            catch(Exception denied){if(client!=null)client.close(false);client=null;result="Status unavailable or session expired. Sign in again with fresh MFA.";}
            final String answer=result;final boolean signed=ok;activity.runOnUiThread(()->show(answer,signed));
        });
    }
    private void signOut(String message){
        if(!active||busy)return;busy=true;controls();password.setText("");otp.setText("");
        worker.execute(()->{boolean closed=client!=null&&client.close(false);client=null;
            activity.runOnUiThread(()->show(closed?message:"Local session cleared; remote closure unconfirmed. Fresh MFA is required.",false));});
    }
    void close(){
        if(!active)return;active=false;connected=false;timer.removeCallbacks(expiry);password.setText("");otp.setText("");controls();
        worker.execute(()->{if(client!=null)client.close(false);client=null;});worker.shutdown();
    }
}
