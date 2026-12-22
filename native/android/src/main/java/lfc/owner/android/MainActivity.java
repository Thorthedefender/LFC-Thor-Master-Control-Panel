package lfc.owner.android;

import android.app.Activity;
import android.app.AlertDialog;
import android.os.Bundle;
import android.text.InputFilter;
import android.text.InputType;
import android.view.View;
import android.view.WindowManager;
import android.widget.ArrayAdapter;
import android.widget.Button;
import android.widget.CheckBox;
import android.widget.EditText;
import android.widget.LinearLayout;
import android.widget.ScrollView;
import android.widget.Spinner;
import android.widget.TextView;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import lfc.owner.android.api.OwnerClient;

/** Dedicated owner APK. No browser, staff identity, offline privileged actions or production origin. */
public final class MainActivity extends Activity {
    private static final String[] COMMANDS={"List registered targets","Target health/version","Server diagnostics","Server config preview (interval,timeout)","Server start preview","Server stop preview","Server restart preview","Application status","Application update preview (SHA-256)","Database status","Database backup preview","Database restore preview (snapshot UUID)","Database migration preview (snapshot UUID)","Refresh owner session","Ecosystem summary (read-only)","Host updater status (read-only)","Check signed owner update offer","Stage signed test APK (no install)"};
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private volatile boolean active;
    private boolean busy,connected,closing,selectingProfile;
    private Button importProfile,clearProfile,refreshTargets;
    private Spinner targetPicker;
    private volatile java.util.List<TargetChoice> choices=java.util.Collections.emptyList();
    private java.util.List<TargetChoice> renderedChoices=null;
    private OwnerClient client;
    private OwnerDeviceVault vault;
    private LinearLayout panel;
    private TextView output;
    private EditText proof,target,op,arg;
    private CheckBox remember,load;
    private Spinner command;
    private Button connect,forget,run,approve,execute,signout,revoke,newOp;
    private String preview="";
    private interface Task {String run()throws Exception;}
    @Override public void onCreate(Bundle saved){
        super.onCreate(saved);getWindow().addFlags(WindowManager.LayoutParams.FLAG_SECURE);
        ScrollView scroll=new ScrollView(this);panel=new LinearLayout(this);panel.setOrientation(LinearLayout.VERTICAL);panel.setPadding(dp(16),dp(16),dp(16),dp(16));
        panel.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);scroll.addView(panel);setContentView(scroll);
        TextView title=text("LFC Thor Master Control Panel",22);if(android.os.Build.VERSION.SDK_INT>=28)title.setAccessibilityHeading(true);
        text("Owner-only • isolated test build • no production access",16);
        text("Server management  •  Applications  •  Databases",18);
        importProfile=button("Import signed owner test profile");
        importProfile.setOnClickListener(v->{if(connected||busy)return;selectingProfile=true;try{BenchProfilePicker.open(this);}catch(android.content.ActivityNotFoundException unavailable){selectingProfile=false;android.widget.Toast.makeText(this,"File picker unavailable",android.widget.Toast.LENGTH_LONG).show();}});
        clearProfile=button("Disconnect imported profile");clearProfile.setEnabled(RuntimeOwnerBench.hasSelection());
        clearProfile.setOnClickListener(v->{if(connected||busy)return;RuntimeOwnerBench.clear();recreate();});
        if(!RuntimeOwnerBench.enabled()){
            text("Disconnected. Import the public owner-only signed profile from the running Pi bench. Verify its certificate fingerprint independently; staff and attendee profiles are not accepted.",16);
            return;
        }
        active=true;
        text("Verified test scope: "+RuntimeOwnerBench.org()+" / "+RuntimeOwnerBench.event(),14);
        proof=input("Synthetic Android owner MFA proof",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD,4096);
        remember=check("Remember encrypted test proof (optional)");load=check("Load saved test proof");
        connect=button("Enroll / verify owner session");forget=button("Forget local test proof");
        refreshTargets=button("Load registered server, application and database targets");
        targetPicker=new Spinner(this);targetPicker.setContentDescription("Registered owner test target");targetPicker.setSaveEnabled(false);panel.addView(targetPicker);
        target=input("Registered target UUID (or select above)",InputType.TYPE_CLASS_TEXT,36);op=input("Stable operation UUID",InputType.TYPE_CLASS_TEXT,36);
        targetPicker.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(android.widget.AdapterView<?> p,View v,int position,long id){Object chosen=p.getItemAtPosition(position);if(chosen instanceof TargetChoice)target.setText(((TargetChoice)chosen).id);}
            public void onNothingSelected(android.widget.AdapterView<?> p){}
        });
        refreshTargets.setOnClickListener(v->work(()->{if(client==null)throw new IllegalStateException();choices=parseTargets(client.targets());return targetList(choices);},false));
        newOp=button("Create new operation UUID");newOp.setOnClickListener(v->op.setText(UUID.randomUUID().toString()));
        arg=input("Command argument",InputType.TYPE_CLASS_TEXT,128);
        command=new Spinner(this);command.setSaveEnabled(false);command.setContentDescription("Typed owner command");
        ArrayAdapter<String> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,COMMANDS);adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);command.setAdapter(adapter);panel.addView(command);
        run=button("Read / preview");approve=button("Approve exact preview");execute=button("Execute / reconcile exact");signout=button("Sign out");revoke=button("Revoke synthetic device");
        output=text("Enter the separate Android synthetic owner proof.",16);output.setTextIsSelectable(true);output.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        connect.setOnClickListener(v->connect());forget.setOnClickListener(v->work(()->{vault().forget();return "Saved test proof removed.";},false));
        run.setOnClickListener(v->readOrPreview());approve.setOnClickListener(v->confirm(true));execute.setOnClickListener(v->confirm(false));
        signout.setOnClickListener(v->disconnect(false));revoke.setOnClickListener(v->new AlertDialog.Builder(this).setTitle("Revoke synthetic device?").setNegativeButton("Cancel",null).setPositiveButton("Revoke",(d,w)->disconnect(true)).show());
        controls();
    }
    private int dp(int v){return (int)(getResources().getDisplayMetrics().density*v+.5f);}
    private TextView text(String value,int size){TextView t=new TextView(this);t.setText(value);t.setTextSize(size);t.setSaveEnabled(false);panel.addView(t);return t;}
    private EditText input(String hint,int type,int max){EditText v=new EditText(this);v.setHint(hint);v.setContentDescription(hint);v.setInputType(type);v.setSingleLine(true);
        v.setFilters(new InputFilter[]{new InputFilter.LengthFilter(max)});v.setSaveEnabled(false);v.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        v.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);panel.addView(v);return v;}
    private Button button(String name){Button b=new Button(this);b.setText(name);b.setAllCaps(false);b.setMinHeight(dp(48));panel.addView(b);return b;}
    private CheckBox check(String name){CheckBox v=new CheckBox(this);v.setText(name);v.setSaveEnabled(false);panel.addView(v);return v;}
    private OwnerDeviceVault vault()throws Exception{if(vault==null)vault=new OwnerDeviceVault(this,RuntimeOwnerBench.origin(),RuntimeOwnerBench.org(),RuntimeOwnerBench.event(),RuntimeOwnerBench.ca(),RuntimeOwnerBench.device());return vault;}
    private static final class TargetChoice {
        final String id,kind,name;
        TargetChoice(String id,String kind,String name){this.id=id;this.kind=kind;this.name=name;}
        @Override public String toString(){return name+" • "+kind;}
    }
    private static java.util.List<TargetChoice> parseTargets(Map<String,Object> data){
        Object rows=data.get("targets");
        if(!(rows instanceof java.util.List)||((java.util.List<?>)rows).size()>100)throw new IllegalArgumentException("Invalid targets");
        java.util.List<TargetChoice> out=new java.util.ArrayList<>();java.util.Set<String> unique=new java.util.HashSet<>();
        for(Object row:(java.util.List<?>)rows){
            if(!(row instanceof Map))throw new IllegalArgumentException("Invalid target");
            Object t=((Map<?,?>)row).get("target_id"),k=((Map<?,?>)row).get("kind"),n=((Map<?,?>)row).get("name");
            if(!(t instanceof String)||!((String)t).matches("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}")||!(k instanceof String)||!(n instanceof String)||((String)n).length()>128||!unique.add((String)t))throw new IllegalArgumentException("Invalid target");
            out.add(new TargetChoice((String)t,(String)k,(String)n));
        }
        return java.util.Collections.unmodifiableList(out);
    }
    private static String targetList(java.util.List<TargetChoice> items){
        if(items.isEmpty())return "No registered targets in this scope.";
        StringBuilder result=new StringBuilder("Registered targets:\n");
        for(TargetChoice item:items)result.append(item.toString()).append("\n").append(item.id).append("\n");
        return result.toString();
    }
    private void renderTargets(){
        if(targetPicker==null||choices==renderedChoices)return;renderedChoices=choices;
        ArrayAdapter<TargetChoice> adapter=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,choices);
        adapter.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);targetPicker.setAdapter(adapter);
    }
    private void controls(){
        if(output==null)return;boolean idle=active&&!busy;
        for(View v:new View[]{connect,proof,remember,load,forget,importProfile})v.setEnabled(idle&&!connected);
        clearProfile.setEnabled(idle&&!connected&&RuntimeOwnerBench.hasSelection());
        for(View v:new View[]{run,approve,execute,target,op,arg,command,signout,revoke,newOp,refreshTargets,targetPicker})v.setEnabled(idle&&connected);
    }
    private void work(Task task,boolean establish){
        if(!active||busy)return;busy=true;controls();output.setText("Working with the scoped test provider…");
        worker.execute(()->{
            String result;boolean good=false;
            try{if(!active)throw new IllegalStateException();result=task.run();good=true;}
            catch(Exception ignored){result="Denied, expired or unavailable. If approval/execution was interrupted, reconcile the exact operation; never assume success.";}
            final String answer=result;final boolean ok=good;
            runOnUiThread(()->{if(!active||isDestroyed())return;busy=false;if(establish)connected=ok;if(ok)renderTargets();output.setText(answer);controls();});
        });
    }
    private void connect(){
        final String entered=proof.getText().toString();proof.setText("");final boolean save=remember.isChecked(),saved=load.isChecked();
        work(()->{
            if(client!=null)client.close(false);client=null;OwnerDeviceVault storage=vault();String token=saved?storage.load():entered;
            OwnerClient next=RuntimeOwnerBench.client(storage.device,token);
            try{next.enroll();Map<String,Object> session=next.open();if(save)storage.save(token);client=next;try{choices=parseTargets(next.targets());}catch(Exception unavailable){choices=java.util.Collections.emptyList();}return "Verified owner session. Device "+storage.device+"\n"+targetList(choices);}
            catch(Exception failure){next.close(false);throw failure;}
        },true);
    }
    private java.nio.file.Path privateStageRoot()throws java.io.IOException{
        java.nio.file.Path root=getFilesDir().toPath().resolve("native-update-test");
        if(!java.nio.file.Files.exists(root,java.nio.file.LinkOption.NOFOLLOW_LINKS)){
            java.nio.file.Files.createDirectory(root,java.nio.file.attribute.PosixFilePermissions.asFileAttribute(
                java.nio.file.attribute.PosixFilePermissions.fromString("rwx------")));
        }
        return root.toAbsolutePath();
    }
    private void readOrPreview(){
        final int choice=command.getSelectedItemPosition();final String t=target.getText().toString(),o=op.getText().toString(),a=arg.getText().toString();
        work(()->{
            if(client==null)throw new IllegalStateException();Map<String,Object> row;
            boolean isPreview=(choice>=4&&choice<=6)||choice==8||(choice>=10&&choice<=12);
            switch(choice){
                case 0:choices=parseTargets(client.targets());return targetList(choices);case 1:row=client.targetStatus(t);break;case 2:row=client.serverDiagnostics(t);break;
                case 3:String[] parts=a.split(",",-1);if(parts.length!=2)throw new IllegalArgumentException();row=client.serverConfig(t,Long.parseLong(parts[0]),Long.parseLong(parts[1]));break;
                case 4:case 5:case 6:row=client.serverPreview(o,t,choice==4?"start":choice==5?"stop":"restart");break;
                case 7:row=client.applicationStatus(t);break;case 8:row=client.applicationPreview(o,t,a);break;
                case 9:row=client.databaseStatus(t);break;case 10:row=client.databasePreview(o,t,"backup",null);break;
                case 11:case 12:row=client.databasePreview(o,t,choice==11?"restore":"migrate",a);break;
                case 13:row=client.status();break;case 14:row=client.summaryStatus();break;case 15:return client.updateStatus();case 16:return FixtureUpdateConfig.check();case 17:return FixtureUpdateConfig.enabled()?FixtureUpdateConfig.stage(privateStageRoot()):"No approved test update channel configured.";default:throw new IllegalArgumentException();
            }
            String result=row.toString();if(isPreview)preview=result;return result;
        },false);
    }
    private void confirm(boolean approval){
        if(busy||!connected||preview.isEmpty()){output.setText("Create an exact typed preview first.");return;}
        new AlertDialog.Builder(this).setTitle(approval?"Approve exact test operation?":"Execute/reconcile exact approved test operation?")
            .setMessage(preview).setNegativeButton("Cancel",null).setPositiveButton(approval?"Approve":"Execute",(dialog,which)->work(()->{
                if(client==null)throw new IllegalStateException();if(approval)client.stepUp();return (approval?client.approve():client.execute()).toString();
            },false)).show();
    }
    private void disconnect(boolean revocation){
        proof.setText("");preview="";connected=false;choices=java.util.Collections.emptyList();renderTargets();
        work(()->{
            boolean confirmed=client!=null&&client.close(revocation);client=null;
            if(revocation)vault().forget();
            return confirmed?(revocation?"Test device revocation confirmed.":"Owner session closed."):"Local session cleared; remote closure/revocation unconfirmed.";
        },false);
    }
    private void leave(){
        if(closing)return;closing=true;active=false;connected=false;preview="";
        if(output!=null){proof.setText("");target.setText("");op.setText("");arg.setText("");output.setText("Disconnected");controls();}
        worker.execute(()->{if(client!=null)client.close(false);client=null;});
        worker.shutdown();
    }
    @Override protected void onActivityResult(int code,int result,android.content.Intent data){
        super.onActivityResult(code,result,data);
        if(code==BenchProfilePicker.REQUEST){selectingProfile=false;if(result==RESULT_OK)BenchProfilePicker.result(this,data,()->recreate());}
    }
    @Override protected void onPause(){super.onPause();if(selectingProfile&&!connected)return;leave();if(!isFinishing())finish();}
    @Override protected void onDestroy(){leave();super.onDestroy();}
}
