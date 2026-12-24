package lfc.owner.android;

import android.app.Activity;
import android.app.AlertDialog;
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
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import lfc.owner.android.api.BoundOwnerTransport;
import lfc.owner.android.api.OwnerClient;
import lfc.owner.android.api.OwnerOperationJournal;

/** Registered mode: status and optional exact early-check queue, no management/install. */
final class RegisteredOwnerPanel {
    private final Activity activity;
    private final LinearLayout container;
    private final RegisteredOwnerStore.Selection selection;
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private final Handler timer=new Handler(Looper.getMainLooper());
    private final EditText password,otp;
    private final Button login,refresh,diagnostics,reports,inventory,signout,forget,review,queue;
    private final TextView status;
    private volatile boolean active=true,connected;
    private boolean busy;
    private boolean recoveryReady,canReview,freshCheck;
    private OwnerClient.PendingView shown;
    private volatile long expires=Long.MAX_VALUE;
    private OwnerClient client; // worker thread only
    private final Runnable expiry=new Runnable(){public void run(){
        if(!active)return;
        if(connected&&!busy&&SystemClock.elapsedRealtime()>=expires){signOut("Owner session expired. Sign in again with fresh MFA.");}
        if(connected&&!busy&&SystemClock.elapsedRealtime()>=expires-240000L){freshCheck=false;controls();}
        timer.postDelayed(this,1000);
    }};
    RegisteredOwnerPanel(Activity a,LinearLayout parent,RegisteredOwnerStore.Selection s,Runnable returnToProfiles){
        activity=a;container=parent;selection=s;
        TextView label=text("Registered owner status",22);label.setTypeface(null,Typeface.BOLD);
        text("Persistent public trust • TEST host • restricted controls",16);
        text("Approved device "+s.profile.device+"\n"+s.profile.origin,14);
        password=input("Owner test password",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD,256);
        otp=input("Fresh 6-digit authenticator code",InputType.TYPE_CLASS_NUMBER|InputType.TYPE_NUMBER_VARIATION_PASSWORD,6);
        login=button("Sign in");refresh=button("Refresh test bench status");diagnostics=button("Read optional host resources");reports=button("Read recent TEST outcomes");inventory=button("Read TEST database inventory");signout=button("Sign out");forget=button("Forget saved public profile");
        text("Optional early check (host must enable it). No CI dispatch or activation. Sign out and back in for fresh 60-second check authority.",14);
        review=button("Review earlier approved-CI check");
        queue=button("Queue / reconcile exact reviewed check");
        status=text("Saved public trust is verified. No credentials are stored.",16);status.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        login.setOnClickListener(v->login());refresh.setOnClickListener(v->refresh());diagnostics.setOnClickListener(v->diagnostics());reports.setOnClickListener(v->reports());inventory.setOnClickListener(v->inventory());signout.setOnClickListener(v->signOut("Owner session closed."));
        review.setOnClickListener(v->reviewCheck());queue.setOnClickListener(v->confirmQueue());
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
        refresh.setVisibility(connected?View.VISIBLE:View.GONE);diagnostics.setVisibility(refresh.getVisibility());reports.setVisibility(refresh.getVisibility());inventory.setVisibility(refresh.getVisibility());signout.setVisibility(refresh.getVisibility());
        review.setVisibility(refresh.getVisibility());queue.setVisibility(refresh.getVisibility());
        for(View v:new View[]{password,otp,login,refresh,diagnostics,reports,inventory,signout,forget})v.setEnabled(active&&!busy);
        review.setEnabled(active&&!busy&&connected&&canReview&&recoveryReady&&freshCheck);
        queue.setEnabled(active&&!busy&&connected&&recoveryReady&&freshCheck&&shown!=null&&shown.lane.equals("bench-check")&&shown.canExecute());
    }
    private void show(String value,boolean signed){if(!active)return;busy=false;connected=signed;
        if(!signed){shown=null;canReview=false;freshCheck=false;recoveryReady=false;}
        status.setText(value);controls();}
    // Only public scope and encrypted same-request metadata are persisted,
    // never the password, MFA code, bearer or session.
    private OwnerOperationJournal journal()throws Exception{
        return new OwnerDeviceVault(activity,selection.profile.origin+"|registered-check|"+selection.profile.profileSha256,
            selection.profile.org,selection.profile.event,selection.profile.ca,selection.profile.device).journal();
    }
    private void publish(String text,boolean signed){
        final OwnerClient.PendingView p=client==null?null:client.pendingView();
        final boolean ready=client!=null&&client.recoveryAvailable()&&(p==null||p.lane.equals("bench-check"));
        final boolean can=ready&&client.canStartNew(),fresh=client!=null&&client.freshRegisteredCheck();
        activity.runOnUiThread(()->{shown=p;recoveryReady=ready;canReview=can;freshCheck=fresh;
            show(text+(p==null?"":"\n\n"+p.summary+"\nLocal record: "+p.state),signed);});
    }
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
                if(!next.registeredMode()||next.boundLevel0()||!active)throw new IllegalStateException("Restricted scope not verified.");
                OwnerOperationJournal recovery=null;try{recovery=journal();}catch(Exception unavailable){}
                next.attachRecovery(recovery);
                client=next;next=null;ok=true;result="Verified registered owner. Test bench status is available. Optional early check requires reviewed host enablement and fresh MFA.";
                if(!client.recoveryAvailable())result+=" Encrypted check recovery is unavailable; checks are disabled.";
            }catch(Exception denied){if(next!=null)next.close(false);}
            finally{Arrays.fill(secret,'\0');}
            publish(result,ok);
        });
    }
    private void refresh(){
        if(!active||busy||!connected)return;busy=true;controls();status.setText("Reading approved test bench status…");
        worker.execute(()->{
            String result;boolean ok=false;
            try{if(!active||client==null||!client.active()||SystemClock.elapsedRealtime()>=expires)throw new IllegalStateException();
                client.status();result=client.updateStatus();ok=true;}
            catch(Exception denied){if(client!=null)client.close(false);client=null;result="Status unavailable or session expired. Sign in again with fresh MFA.";}
            publish(result,ok);
        });
    }
    private void diagnostics(){
        if(!active||busy||!connected)return;busy=true;controls();status.setText("Reading reviewed TEST host resources…");
        worker.execute(()->{
            String result;
            try{if(client==null||!client.active()||SystemClock.elapsedRealtime()>=expires)throw new IllegalStateException();
                result=client.registeredHostDiagnostics();}
            catch(Exception denied){result="Host resources unavailable or denied. The TEST host must separately enable diagnostics. No change requested.";}
            boolean signed=client!=null&&client.active()&&SystemClock.elapsedRealtime()<expires;
            if(!signed&&client!=null){client.close(false);client=null;}
            publish(result,signed);
        });
    }
    private void inventory(){
        if(!active||busy||!connected)return;busy=true;controls();status.setText("Reading verified TEST database inventory…");
        worker.execute(()->{
            String result;
            try{if(client==null||!client.active()||SystemClock.elapsedRealtime()>=expires)throw new IllegalStateException();
                result=client.registeredStoreInventory();}
            catch(Exception denied){result="Database inventory unavailable or denied. Explicit TEST inventory enablement required. No change requested.";}
            boolean signed=client!=null&&client.active()&&SystemClock.elapsedRealtime()<expires;
            if(!signed&&client!=null){client.close(false);client=null;}
            publish(result,signed);
        });
    }
    private void reports(){
        if(!active||busy||!connected)return;busy=true;controls();status.setText("Reading recent TEST update outcomes…");
        worker.execute(()->{
            String result;
            try{if(client==null||!client.active()||SystemClock.elapsedRealtime()>=expires)throw new IllegalStateException();
                result=client.registeredUpdateReports();}
            catch(Exception denied){result="Recent TEST outcomes unavailable or denied. Explicit reports enablement required. No change requested.";}
            boolean signed=client!=null&&client.active()&&SystemClock.elapsedRealtime()<expires;
            if(!signed&&client!=null){client.close(false);client=null;}
            publish(result,signed);
        });
    }
    private void reviewCheck(){
        if(!active||busy||!connected||!canReview||!freshCheck)return;
        busy=true;controls();status.setText("Reviewing committed TEST manifest…");
        worker.execute(()->{
            String result;
            try{if(client==null||!client.freshRegisteredCheck())throw new IllegalStateException();
                client.benchCheckReview(UUID.randomUUID().toString());
                result="Review verified. Confirm the exact earlier check below. A receipt does not mean an update was installed.";
            }catch(Exception denied){result="Early check unavailable, denied or MFA too old. The test host must explicitly enable it. No queue requested.";}
            publish(result,client!=null&&client.active());
        });
    }
    private void confirmQueue(){
        if(!active||busy||!connected||!freshCheck||shown==null||!shown.lane.equals("bench-check")||!shown.canExecute())return;
        final String request=shown.operation;
        new AlertDialog.Builder(activity).setTitle("Queue exact TEST check?")
            .setMessage(shown.summary+"\n\nQueue or reconcile only this request. This does not dispatch CI or activate a release.")
            .setNegativeButton("Cancel",null).setPositiveButton("Queue / reconcile",(d,w)->{
                if(!active||busy||!connected||shown==null||!shown.operation.equals(request)||!freshCheck)return;
                busy=true;controls();status.setText("Checking exact review and queue receipt…");
                worker.execute(()->{
                    String result;
                    try{if(client==null||!client.freshRegisteredCheck()||client.pendingView()==null||!request.equals(client.pendingView().operation))throw new IllegalStateException();
                        result=client.benchCheckQueue();
                    }catch(Exception denied){result="Queue outcome unavailable or denied. Preserve any pending request. Fresh MFA is required; do not start a different check while outcome is uncertain.";}
                    publish(result,client!=null&&client.active());
                });
            }).show();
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
