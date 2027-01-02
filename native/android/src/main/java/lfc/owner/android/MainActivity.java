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
import lfc.owner.android.api.OwnerPresentation;
import lfc.owner.android.api.OwnerResources;
import lfc.owner.android.api.OwnerOperationJournal;

/** Dedicated owner APK. No browser, staff identity, offline privileged actions or production origin. */
public final class MainActivity extends Activity {
    private static final String[] COMMANDS={"List registered targets","Target health/version","Server and test host diagnostics","Server config preview (interval,timeout)","Server start preview","Server stop preview","Server restart preview","Application status","Application update preview (SHA-256)","Database status","Database backup preview","Database restore preview (snapshot UUID)","Database migration preview (snapshot UUID)","Refresh owner session","Ecosystem summary (read-only)","Host updater status (read-only)","Check signed owner update offer","Stage signed test APK (no install)","Create absent test database","Update synthetic fixture","Reset test database (backup)","Delete test database (backup)","Refresh registered and approved device choices","Review exact add/remove device","Refresh separate simulated release targets","Review exact promotion/rollback","Review exact earlier approved-CI bench check"};
    private final ExecutorService worker=Executors.newSingleThreadExecutor();
    private volatile boolean active;
    private boolean busy,connected,closing,selectingProfile,recreating;
    private Button importProfile,clearProfile,refreshTargets;
    private Spinner targetPicker,category,argumentPicker;
    private volatile java.util.List<OwnerPresentation.Target> choices=java.util.Collections.emptyList();
    private volatile java.util.List<OwnerPresentation.Choice> arguments=java.util.Collections.emptyList();
    private volatile String argumentTarget="";
    private volatile long argumentUntil;
    private java.util.List<OwnerPresentation.Target> renderedChoices=null;
    private java.util.List<OwnerPresentation.Choice> renderedArguments=null;
    private int renderedCategory=-1;
    private final java.util.List<Integer> commandIds=new java.util.ArrayList<>();
    private static final String[] CATEGORIES={"Overview","Servers","Applications","Databases","Updates","Bound devices","Simulated production promotion"};
    private static final int[][] GROUPS={{0,13,14,15},{1,2,3,4,5,6},{1,7,8},{1,9,10,11,12,18,19,20,21},{15,16,17,26},{22,23},{24,25}};
    private static final String[] KINDS={"","server","application","database","","",""};
    private OwnerClient.PendingView shownPending;
    private boolean recoveryReady;
    private final android.os.Handler expiryWatch=new android.os.Handler(android.os.Looper.getMainLooper());
    private ScrollView scroll;
    private OwnerClient client;
    private RegisteredOwnerPanel registeredPanel;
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
        scroll=new ScrollView(this);panel=new LinearLayout(this);panel.setOrientation(LinearLayout.VERTICAL);panel.setPadding(dp(16),dp(16),dp(16),dp(16));
        panel.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO_EXCLUDE_DESCENDANTS);scroll.addView(panel);setContentView(scroll);
        TextView title=text("LFC Thor Master Control Panel",22);if(android.os.Build.VERSION.SDK_INT>=28)title.setAccessibilityHeading(true);
        text("Owner-only • isolated test build • no production access",16);
        if(RegisteredOwnerStore.configured(this)){
            try{registeredPanel=new RegisteredOwnerPanel(this,panel,RegisteredOwnerStore.load(this),this::recreateProfile);}
            catch(Exception denied){
                text("Stored public profile, approved pins or local device key unavailable. No connection attempted.",16);
                button("Forget saved public profile").setOnClickListener(v->{try{RegisteredOwnerStore.forget(this);recreateProfile();}catch(Exception unavailable){android.widget.Toast.makeText(this,"Public profile not cleared.",android.widget.Toast.LENGTH_LONG).show();}});
            }return;
        }
        button("Import stable registered owner TEST profile").setOnClickListener(v->{if(!connected&&!busy)RegisteredOwnerSetup.open(this,this::recreateProfile);});
        text("Server management  •  Applications  •  Databases",18);
        button("Prepare registered owner device").setOnClickListener(v->{if(!connected&&!busy)BoundOwnerSetup.enrollment(this);});
        button("Connect registered IPv6 device").setOnClickListener(v->{if(!connected&&!busy)BoundOwnerSetup.connect(this,()->recreate());});
        importProfile=button("Import signed owner test profile");
        importProfile.setOnClickListener(v->{if(connected||busy)return;selectingProfile=true;try{BenchProfilePicker.open(this);}catch(android.content.ActivityNotFoundException unavailable){selectingProfile=false;android.widget.Toast.makeText(this,"File picker unavailable",android.widget.Toast.LENGTH_LONG).show();}});
        clearProfile=button("Disconnect imported profile");clearProfile.setEnabled(RuntimeOwnerBench.hasSelection());
        clearProfile.setOnClickListener(v->{if(connected||busy)return;RuntimeOwnerBench.clear();recreate();});
        if(!RuntimeOwnerBench.enabled()){
            text("Disconnected. Prepare your registered IPv6 device or import a signed legacy test profile. Both require verified server trust; staff and attendee profiles are not accepted.",16);
            return;
        }
        active=true;
        text("Verified test scope: "+RuntimeOwnerBench.org()+" / "+RuntimeOwnerBench.event(),14);
        proof=input("Synthetic Android owner MFA proof",InputType.TYPE_CLASS_TEXT|InputType.TYPE_TEXT_VARIATION_PASSWORD,4096);
        remember=check("Remember encrypted test proof (optional)");load=check("Load saved test proof");
        connect=button("Enroll / verify owner session");forget=button("Forget local test proof");
        refreshTargets=button("Refresh registered targets");
        category=new Spinner(this);category.setSaveEnabled(false);category.setContentDescription("Owner management workspace");
        ArrayAdapter<String> categories=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,CATEGORIES);categories.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);
        category.setAdapter(categories);panel.addView(category);
        targetPicker=new Spinner(this);targetPicker.setContentDescription("Registered owner test target");targetPicker.setSaveEnabled(false);panel.addView(targetPicker);
        target=input("Verified registered target UUID",InputType.TYPE_CLASS_TEXT,36);target.setFocusable(false);op=input("Stable operation UUID",InputType.TYPE_CLASS_TEXT,36);op.setFocusable(false);
        targetPicker.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(android.widget.AdapterView<?> p,View v,int position,long id){
                Object item=p.getItemAtPosition(position);String next=item instanceof OwnerPresentation.Target?((OwnerPresentation.Target)item).id:"";
                target.setText(next);if(!next.equals(argumentTarget)){clearArguments();renderArguments();}
                controls();
            }
            public void onNothingSelected(android.widget.AdapterView<?> p){target.setText("");clearArguments();renderArguments();controls();}
        });
        refreshTargets.setOnClickListener(v->work(()->{if(client==null)throw new IllegalStateException();clearArguments();choices=OwnerPresentation.targets(client.targets());return targetList(choices);},false));
        newOp=button("Create new operation UUID");newOp.setOnClickListener(v->{
            if(shownPending!=null&&shownPending.blocksNew()){output.setText("Reconcile the exact pending operation first.");return;}
            op.setText(UUID.randomUUID().toString());preview="";controls();
        });
        arg=input("Typed command argument",InputType.TYPE_CLASS_TEXT,128);
        argumentPicker=new Spinner(this);argumentPicker.setSaveEnabled(false);argumentPicker.setContentDescription("Registered application candidate or database backup");panel.addView(argumentPicker);
        command=new Spinner(this);command.setSaveEnabled(false);command.setContentDescription("Typed owner command");panel.addView(command);
        command.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(android.widget.AdapterView<?> p,View v,int position,long id){controls();}
            public void onNothingSelected(android.widget.AdapterView<?> p){controls();}
        });
        argumentPicker.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(android.widget.AdapterView<?> p,View v,int position,long id){controls();}
            public void onNothingSelected(android.widget.AdapterView<?> p){controls();}
        });
        category.setOnItemSelectedListener(new android.widget.AdapterView.OnItemSelectedListener(){
            public void onItemSelected(android.widget.AdapterView<?> p,View v,int position,long id){renderWorkspace();controls();}
            public void onNothingSelected(android.widget.AdapterView<?> p){controls();}
        });
        run=button("Read / preview");approve=button("Approve exact preview");execute=button("Execute / reconcile exact");signout=button("Sign out");revoke=button("Revoke synthetic device");
        output=text("Enter the separate Android synthetic owner proof.",16);output.setTextIsSelectable(true);output.setAccessibilityLiveRegion(View.ACCESSIBILITY_LIVE_REGION_POLITE);
        connect.setOnClickListener(v->connect());forget.setOnClickListener(v->work(()->{vault().forget();return "Saved test proof removed.";},false));
        run.setOnClickListener(v->readOrPreview());approve.setOnClickListener(v->confirm(true));execute.setOnClickListener(v->confirm(false));
        signout.setOnClickListener(v->requestSignout());revoke.setOnClickListener(v->{
            if(shownPending!=null&&shownPending.blocksNew())return;
            new AlertDialog.Builder(this).setTitle("Revoke synthetic device?").setNegativeButton("Cancel",null).setPositiveButton("Revoke",(d,w)->disconnect(true)).show();
        });
        renderWorkspace();controls();expiryWatch.postDelayed(expiryCheck,1000);
    }
    private void recreateProfile(){recreating=true;recreate();}
    private int dp(int v){return (int)(getResources().getDisplayMetrics().density*v+.5f);}
    private TextView text(String value,int size){TextView t=new TextView(this);t.setText(value);t.setTextSize(size);t.setSaveEnabled(false);panel.addView(t);return t;}
    private EditText input(String hint,int type,int max){EditText v=new EditText(this);v.setHint(hint);v.setContentDescription(hint);v.setInputType(type);v.setSingleLine(true);
        v.setFilters(new InputFilter[]{new InputFilter.LengthFilter(max)});v.setSaveEnabled(false);v.setImportantForAutofill(View.IMPORTANT_FOR_AUTOFILL_NO);
        v.setImeOptions(android.view.inputmethod.EditorInfo.IME_FLAG_NO_PERSONALIZED_LEARNING);panel.addView(v);return v;}
    private Button button(String name){Button b=new Button(this);b.setText(name);b.setAllCaps(false);b.setMinHeight(dp(48));panel.addView(b);return b;}
    private CheckBox check(String name){CheckBox v=new CheckBox(this);v.setText(name);v.setSaveEnabled(false);panel.addView(v);return v;}
    private OwnerDeviceVault vault()throws Exception{if(vault==null)vault=new OwnerDeviceVault(this,RuntimeOwnerBench.origin(),RuntimeOwnerBench.org(),RuntimeOwnerBench.event(),RuntimeOwnerBench.ca(),RuntimeOwnerBench.device());return vault;}
    private final Runnable expiryCheck=new Runnable(){public void run(){
        if(!active)return;
        if(connected&&!busy&&(client==null||!client.active())){leave();finish();return;}
        if(!busy&&!argumentTarget.isEmpty()&&!argumentFresh()){clearArguments();renderArguments();controls();output.setText("Owning resource report expired. Refresh status before selecting a candidate or backup.");}
        expiryWatch.postDelayed(this,1000);
    }};
    private static String targetList(java.util.List<OwnerPresentation.Target> items){
        if(items.isEmpty())return "No registered targets in this scope.";
        StringBuilder result=new StringBuilder("Registered targets: "+items.size()+"\n");
        for(OwnerPresentation.Target item:items)result.append(item.toString()).append("\n").append(item.id).append("\n");
        return result.toString();
    }
    private int group(){int selected=category==null?0:category.getSelectedItemPosition();return selected<0||selected>=GROUPS.length?0:selected;}
    private int selectedCommand(){int row=command==null?-1:command.getSelectedItemPosition();return row>=0&&row<commandIds.size()?commandIds.get(row):-1;}
    private boolean previewCommand(int choice){return (choice>=4&&choice<=6)||choice==8||(choice>=10&&choice<=12)||(choice>=18&&choice<=21)||choice==23||choice==25||choice==26;}
    private OwnerPresentation.Target chosenTarget(){Object item=targetPicker==null?null:targetPicker.getSelectedItem();return item instanceof OwnerPresentation.Target?(OwnerPresentation.Target)item:null;}
    private OwnerPresentation.Choice chosenArgument(){Object item=argumentPicker.getSelectedItem();return item instanceof OwnerPresentation.Choice?(OwnerPresentation.Choice)item:null;}
    private void renderWorkspace(){
        if(category==null||command==null||targetPicker==null)return;
        int group=group();boolean changed=group!=renderedCategory;
        if(changed){
            clearArguments();renderedCategory=group;commandIds.clear();java.util.List<String> labels=new java.util.ArrayList<>();
            for(int id:GROUPS[group]){commandIds.add(id);labels.add(COMMANDS[id]);}
            ArrayAdapter<String> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,labels);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);command.setAdapter(a);
        }
        if(changed||renderedChoices!=choices){
            String prior=target.getText().toString();renderedChoices=choices;
            java.util.List<OwnerPresentation.Target> filtered=OwnerPresentation.filter(choices,KINDS[group]);int select=0;
            for(int i=0;i<filtered.size();i++)if(filtered.get(i).id.equals(prior))select=i;
            ArrayAdapter<OwnerPresentation.Target> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,filtered);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);targetPicker.setAdapter(a);
            if(filtered.isEmpty())target.setText("");else targetPicker.setSelection(select);
        }
        renderArguments();
    }
    private boolean argumentFresh(){return android.os.SystemClock.elapsedRealtime()<argumentUntil;}
    private void clearArguments(){arguments=java.util.Collections.emptyList();argumentTarget="";argumentUntil=0;}
    private void renderArguments(){
        if(argumentPicker==null||arguments==renderedArguments)return;
        renderedArguments=arguments;
        ArrayAdapter<OwnerPresentation.Choice> a=new ArrayAdapter<>(this,android.R.layout.simple_spinner_item,arguments);a.setDropDownViewResource(android.R.layout.simple_spinner_dropdown_item);argumentPicker.setAdapter(a);
    }
    private void controls(){
        if(output==null)return;boolean idle=active&&!busy;boolean dynamic=RuntimeOwnerBench.hasSelection();
        for(View v:new View[]{connect,proof,importProfile})v.setEnabled(idle&&!connected);
        for(View v:new View[]{remember,load,forget})v.setEnabled(idle&&!connected&&!dynamic);
        clearProfile.setEnabled(idle&&!connected&&dynamic);
        for(View v:new View[]{proof,connect,remember,load,forget})v.setVisibility(connected?View.GONE:View.VISIBLE);
        if(dynamic){remember.setVisibility(View.GONE);load.setVisibility(View.GONE);forget.setVisibility(View.GONE);}
        for(View v:new View[]{category,command,run,refreshTargets,signout,revoke})v.setVisibility(connected?View.VISIBLE:View.GONE);
        boolean targetNeeded=connected&&group()>=1&&group()<=3;
        targetPicker.setVisibility(targetNeeded?View.VISIBLE:View.GONE);target.setVisibility(targetNeeded?View.VISIBLE:View.GONE);
        int choice=selectedCommand();boolean previewAction=previewCommand(choice),blocked=shownPending!=null&&shownPending.blocksNew();
        boolean levelChoice=choice==23||choice==25;boolean candidateChoice=choice==8||choice==11||choice==12||choice==20||choice==21||levelChoice;
        arg.setVisibility(connected&&choice==3?View.VISIBLE:View.GONE);
        if(choice==3){arg.setHint("Heartbeat 50–500, timeout 500–5000 ms");arg.setContentDescription("Heartbeat interval and health timeout in milliseconds, comma separated");}
        argumentPicker.setVisibility(connected&&candidateChoice?View.VISIBLE:View.GONE);
        op.setVisibility(connected&&(previewAction||shownPending!=null)?View.VISIBLE:View.GONE);
        newOp.setVisibility(connected&&previewAction?View.VISIBLE:View.GONE);
        approve.setVisibility(connected&&shownPending!=null?View.VISIBLE:View.GONE);execute.setVisibility(approve.getVisibility());
        for(View v:new View[]{category,command,refreshTargets,signout})v.setEnabled(idle&&connected);
        targetPicker.setEnabled(idle&&connected&&targetNeeded&&chosenTarget()!=null);target.setEnabled(false);op.setEnabled(false);
        arg.setEnabled(idle&&connected&&choice==3);
        boolean candidateReady=!candidateChoice||(argumentFresh()&&chosenArgument()!=null&&(levelChoice?argumentTarget.equals(choice==23?"device-admin":"promotion"):chosenTarget()!=null&&chosenTarget().id.equals(argumentTarget)));
        argumentPicker.setEnabled(idle&&connected&&candidateChoice&&candidateReady&&!blocked);
        newOp.setEnabled(idle&&connected&&previewAction&&!blocked&&recoveryReady);
        run.setEnabled(idle&&connected&&(choice<22||(client!=null&&client.boundLevel0()))&&(!targetNeeded||chosenTarget()!=null)&&candidateReady&&(!previewAction||(!blocked&&recoveryReady)));
        execute.setText(shownPending!=null&&shownPending.lane.equals("bench-check")?"Queue / reconcile exact check":"Execute / reconcile");
        approve.setEnabled(idle&&connected&&recoveryReady&&shownPending!=null&&!preview.isEmpty()&&shownPending.canApprove());
        execute.setEnabled(idle&&connected&&recoveryReady&&shownPending!=null&&!preview.isEmpty()&&shownPending.canExecute());
        revoke.setEnabled(idle&&connected&&!blocked);
    }
    private void work(Task task,boolean establish){
        if(!active||busy)return;busy=true;controls();output.setText("Working with the scoped test provider…");
        worker.execute(()->{
            String result;boolean good=false;
            try{if(!active)throw new IllegalStateException();result=task.run();good=true;}
            catch(Exception ignored){result="Denied, expired or unavailable. If approval/execution was interrupted, reconcile the exact operation; never assume success.";}
            final String answer=result;final boolean ok=good;
            runOnUiThread(()->{if(!active||isDestroyed())return;busy=false;if(establish)connected=ok;
                shownPending=client==null?null:client.pendingView();recoveryReady=client!=null&&client.recoveryAvailable();
                if(shownPending!=null){preview=shownPending.summary+"\nRecorded state: "+shownPending.state;if(op.getText().length()==0||shownPending.blocksNew()||"previewed".equals(shownPending.state))op.setText(shownPending.operation);}
                else preview="";
                if(ok)renderWorkspace();else renderArguments();output.setText(answer+(shownPending!=null?"\n\nRecorded exact operation:\n"+preview:""));
                controls();if(scroll!=null)scroll.post(()->{if(active)scroll.smoothScrollTo(0,output.getTop());});});
        });
    }
    private void connect(){
        final String entered=proof.getText().toString();proof.setText("");final boolean save=!RuntimeOwnerBench.hasSelection()&&remember.isChecked(),saved=!RuntimeOwnerBench.hasSelection()&&load.isChecked();
        work(()->{
            if(client!=null)client.close(false);client=null;OwnerDeviceVault storage=vault();String token=saved?storage.load():entered;
            OwnerClient next=RuntimeOwnerBench.client(storage.device,token);
            try{next.enroll();next.open();if(save)storage.save(token);client=next;
                OwnerOperationJournal journal=null;try{journal=storage.journal();}catch(Exception unavailable){}
                next.attachRecovery(journal);
                try{choices=OwnerPresentation.targets(next.targets());}catch(Exception unavailable){choices=java.util.Collections.emptyList();}
                return "Verified owner session. Device "+storage.device+"\n"+targetList(choices)+(next.recoveryAvailable()?"":"\nEncrypted recovery unavailable: read-only management.");
            }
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
    private void readOrPreview(){readOrPreview(false);}
    @SuppressWarnings("deprecation") // API 26–27 package version code and legacy package-info overload.
    private void readOrPreview(boolean confirmed){
        final int choice=selectedCommand();
        if(choice==17&&!confirmed){
            new android.app.AlertDialog.Builder(this).setTitle("Stage signed owner TEST APK?")
                .setMessage("Stage exact signed test bytes only. Do not install or remove the existing owner app.").setNegativeButton("Cancel",null)
                .setPositiveButton("Stage",(d,w)->readOrPreview(true)).show();return;
        }
        String version=null;long code=-1;
        if(choice==16){try{android.content.pm.PackageInfo info=getPackageManager().getPackageInfo(getPackageName(),0);
            version=info.versionName;code=android.os.Build.VERSION.SDK_INT>=28?info.getLongVersionCode():info.versionCode;
        }catch(android.content.pm.PackageManager.NameNotFoundException|RuntimeException unavailable){}}
        final String installedVersion=version;final long installedCode=code;
        final lfc.owner.android.api.OwnerBenchSession captured=RuntimeOwnerBench.current();OwnerPresentation.Target selected=chosenTarget();
        final String t=selected==null?"":selected.id;
        if(previewCommand(choice)&&(op.getText().length()==0||(shownPending!=null&&shownPending.state.matches("completed|failed")&&shownPending.operation.equals(op.getText().toString()))))op.setText(UUID.randomUUID().toString());
        final String o=op.getText().toString();OwnerPresentation.Choice exact=chosenArgument();
        final String a=(choice==8||choice==11||choice==12||choice==20||choice==21||choice==23||choice==25)?(exact==null?"":exact.id):arg.getText().toString();
        work(()->{
            if(client==null)throw new IllegalStateException();Map<String,Object> row;
            switch(choice){
                case 0:clearArguments();choices=OwnerPresentation.targets(client.targets());return targetList(choices);
                case 1:row=client.targetStatus(t);break;case 2:return client.serverDiagnosticsDisplay(t);
                case 3:String[] parts=a.split(",",-1);if(parts.length!=2)throw new IllegalArgumentException();row=client.serverConfig(t,Long.parseLong(parts[0]),Long.parseLong(parts[1]));break;
                case 4:case 5:case 6:row=client.serverPreview(o,t,choice==4?"start":choice==5?"stop":"restart");break;
                case 7:{clearArguments();OwnerResources.View view=OwnerResources.application(client.applicationStatus(t));arguments=view.choices;argumentTarget=t;argumentUntil=android.os.SystemClock.elapsedRealtime()+30000;return view.text;}
                case 8:if(!argumentFresh()||!argumentTarget.equals(t))throw new IllegalStateException("Candidate selection expired");clearArguments();row=client.applicationPreview(o,t,a);break;
                case 9:{clearArguments();OwnerResources.View view=OwnerResources.database(client.databaseStatus(t));arguments=view.choices;argumentTarget=t;argumentUntil=android.os.SystemClock.elapsedRealtime()+30000;return view.text;}
                case 10:clearArguments();row=client.databasePreview(o,t,"backup",null);break;
                case 18:case 19:clearArguments();row=client.databasePreview(o,t,choice==18?"create":"update",null);break;
                case 11:case 12:case 20:case 21:if(!argumentFresh()||!argumentTarget.equals(t))throw new IllegalStateException("Backup selection expired");clearArguments();row=client.databasePreview(o,t,choice==11?"restore":choice==12?"migrate":choice==20?"reset":"delete",a);break;
                case 13:row=client.status();break;
                case 14:return OwnerPresentation.summary(client.summaryStatus());
                case 15:return client.updateStatus();case 16:return RuntimeOwnerBench.update(captured,false,null,installedVersion,installedCode);
                case 17:return RuntimeOwnerBench.update(captured,true,privateStageRoot(),null,-1);
                case 26:clearArguments();row=client.benchCheckReview(o);break;
                case 22:case 24:{clearArguments();String lane=choice==22?"device-admin":"promotion";arguments=client.level0List(lane);argumentTarget=lane;argumentUntil=android.os.SystemClock.elapsedRealtime()+30000;
                    return arguments.isEmpty()?"No eligible bound choices.":"Select the reviewed provider option in the corresponding preview command.\n"+arguments.toString();}
                case 23:case 25:{String lane=choice==23?"device-admin":"promotion";if(!argumentFresh()||!argumentTarget.equals(lane))throw new IllegalStateException("Level 0 selection expired");clearArguments();row=client.level0Preview(lane,o,a);break;}
                default:throw new IllegalArgumentException();
            }
            if(previewCommand(choice)){OwnerClient.PendingView p=client.pendingView();if(p==null)throw new IllegalStateException();return p.summary;}
            return row.toString();
        },false);
    }
    private void confirm(boolean approval){
        if(busy||!connected||shownPending==null||preview.isEmpty()||!recoveryReady||(approval?!shownPending.canApprove():!shownPending.canExecute())){output.setText("Create or recover an exact typed preview first.");return;}
        final boolean wake=shownPending.lane.equals("bench-check");
        new AlertDialog.Builder(this).setTitle(wake?"Queue / reconcile exact approved-CI test check?":approval?"Approve exact test operation?":"Execute/reconcile exact approved test operation?")
            .setMessage(preview).setNegativeButton("Cancel",null).setPositiveButton(wake?"Queue / reconcile":approval?"Approve":"Execute",(dialog,which)->work(()->{
                if(client==null)throw new IllegalStateException();if(!approval&&client.pendingView()!=null&&client.pendingView().lane.equals("bench-check")){clearArguments();return client.benchCheckQueue();}
                if(approval||client.boundLevel0())client.stepUp();if(!approval)clearArguments();return (approval?client.approve():client.execute()).toString();
            },false)).show();
    }
    private void requestSignout(){
        if(shownPending!=null&&shownPending.blocksNew()){
            new AlertDialog.Builder(this).setTitle("Unresolved exact operation")
                .setMessage("The encrypted test journal retains the exact operation for the same device and event. Reconnect with a fresh owner proof to reconcile. Leave the current session?")
                .setNegativeButton("Stay",null).setPositiveButton("Sign out",(d,w)->disconnect(false)).show();
        }else disconnect(false);
    }
    private void disconnect(boolean revocation){
        proof.setText("");preview="";connected=false;choices=java.util.Collections.emptyList();clearArguments();shownPending=null;renderWorkspace();
        work(()->{
            boolean confirmed=client!=null&&client.close(revocation);client=null;
            if(revocation)vault().forget();
            return confirmed?(revocation?"Test device revocation confirmed.":"Owner session closed."):"Local session cleared; remote closure/revocation unconfirmed.";
        },false);
    }
    private void leave(){
        if(closing)return;closing=true;active=false;connected=false;preview="";expiryWatch.removeCallbacks(expiryCheck);
        if(output!=null){proof.setText("");target.setText("");op.setText("");arg.setText("");output.setText("Disconnected");controls();}
        worker.execute(()->{if(client!=null)client.close(false);client=null;});
        worker.shutdown();
    }
    @Override protected void onActivityResult(int code,int result,android.content.Intent data){
        super.onActivityResult(code,result,data);
        if(code==BenchProfilePicker.REQUEST){selectingProfile=false;if(result==RESULT_OK)BenchProfilePicker.result(this,data,()->recreate());}
    }
    @Override protected void onPause(){super.onPause();if(recreating)return;if(registeredPanel!=null){registeredPanel.close();if(!isFinishing())finish();return;}if(selectingProfile&&!connected)return;leave();if(!isFinishing())finish();}
    @Override protected void onDestroy(){if(registeredPanel!=null){registeredPanel.close();worker.shutdown();}else leave();super.onDestroy();}
}
