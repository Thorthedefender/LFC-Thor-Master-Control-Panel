#include "../api/client_identity.hpp"
#include "workspace.hpp"
#include "registered_workspace.hpp"
#include "secure_transport.hpp"
#include "bench_transport.hpp"
#include "bound_device_key.hpp"
#include "../connector/bound_transport.hpp"
#include <set>
#include <objbase.h>
#include "vault.hpp"
#include "operation_vault.hpp"
#include "../api/client.hpp"
#include "../api/presentation.hpp"
#include "fixture_update_config.hpp"
#include "update_bench.hpp"
#include "update_cng.hpp"
#include "update_win_store.hpp"
#include <memory>
#include <thread>
#include <chrono>
#include <functional>
#include <stdexcept>
#include <array>
#include <algorithm>
namespace lfc::owner {
namespace {
constexpr UINT Finished=WM_APP+1;
enum Id{Origin=100,Org,Event,Device,Proof,Target,Operation,Argument,Command,Connect,Run,Approve,Execute,SignOut,Revoke,Remember,Load,Forget,Output,Import,NewOp,Category,Choice,PrepareBound,ImportBound,RegisteredMode};
constexpr std::array<const wchar_t*,27> choices={L"List registered targets",L"Target health / version",L"Server and test host diagnostics",L"Server config preview (interval,timeout)",L"Server start preview",L"Server stop preview",L"Server restart preview",L"Application status",L"Application update preview (candidate SHA-256)",L"Database status",L"Database backup preview",L"Database restore preview (snapshot UUID)",L"Database migration preview (snapshot UUID)",L"Refresh owner session",L"Ecosystem summary (read-only)",L"Host updater status (read-only)",L"Check signed owner update offer",L"Stage signed owner TEST EXE",L"Create absent test database",L"Update synthetic fixture",L"Reset test database (backup)",L"Delete test database (backup)",L"List approved Master devices",L"Preview selected device change",L"List manual promotion targets",L"Preview selected promotion",L"Review earlier approved-CI bench check"};
std::wstring widen(std::string_view text){
    if(text.empty())return {};
    int size=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0);
    if(size<=0)throw std::runtime_error("Invalid response encoding");
    std::wstring out(static_cast<std::size_t>(size),L'\0');
    MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),out.data(),size);return out;
}
std::string narrow(std::wstring_view text){
    std::string result;for(wchar_t c:text){if(c<32||c>126)throw std::invalid_argument("Expected fixture ASCII");result.push_back(static_cast<char>(c));}return result;
}
struct Workspace {
    HWND window=nullptr;HINSTANCE instance=nullptr;std::array<HWND,26> controls{};
    std::unique_ptr<Transport> transport;std::shared_ptr<bench::BenchTls> bench_session;std::shared_ptr<BoundProfile> bound_profile;std::unique_ptr<OwnerClient> owner;std::unique_ptr<OperationJournal> recovery;Scope connected_scope;
    std::vector<presentation::Target> targets;std::vector<std::string> rendered_ids;bool expired_displayed=false;
    std::vector<presentation::Choice> arguments;std::string argument_target,argument_kind;std::chrono::steady_clock::time_point argument_until{};
    std::vector<int> command_ids;
    std::thread worker;bool busy=false,closing=false;int exit_code=0;std::wstring pending_display;
    bool profile_active(){return (!bound_profile||bound_profile->active())&&(!bench_session||bench_session->active(bench::wall_seconds(),bench::monotonic_millis()));}
    bool argument_fresh()const{return std::chrono::steady_clock::now()<argument_until;}
    void clear_arguments(){arguments.clear();argument_kind.clear();argument_target.clear();argument_until={};}
    void load_targets(const Json& result){targets=presentation::targets(result);clear_arguments();}
    int category(){return static_cast<int>(SendMessageW(get(Category),CB_GETCURSEL,0,0));}
    int command(){
        auto row=SendMessageW(get(Command),CB_GETCURSEL,0,0);
        return row>=0&&static_cast<std::size_t>(row)<command_ids.size()?command_ids[static_cast<std::size_t>(row)]:-1;
    }
    void render_commands(){
        switch(category()){
            case 0:command_ids={0,1,13,14};break;
            case 1:command_ids={1,2,3,4,5,6};break;
            case 2:command_ids={1,7,8};break;
            case 3:command_ids={1,9,10,11,12,18,19,20,21};break;
            case 4:command_ids={15,16,17};break;
            case 5:command_ids={22,23,24,25,26};break;
            default:command_ids.clear();
        }
        SendMessageW(get(Command),CB_RESETCONTENT,0,0);
        for(int id:command_ids)SendMessageW(get(Command),CB_ADDSTRING,0,reinterpret_cast<LPARAM>(choices[static_cast<std::size_t>(id)]));
        if(!command_ids.empty())SendMessageW(get(Command),CB_SETCURSEL,0,0);
    }
    std::string selected_target(){
        auto row=SendMessageW(get(Target),CB_GETCURSEL,0,0);
        return row>=0&&static_cast<std::size_t>(row)<rendered_ids.size()?rendered_ids[static_cast<std::size_t>(row)]:std::string{};
    }
    void render_targets(){
        auto prior=selected_target();rendered_ids.clear();SendMessageW(get(Target),CB_RESETCONTENT,0,0);std::size_t selection=0;
        constexpr std::array<std::string_view,6> kinds={"all","server","application","database","none","none"};
        int c=category();if(c<0||c>=static_cast<int>(kinds.size()))return;
        for(const auto& row:presentation::filter(targets,kinds[static_cast<std::size_t>(c)])){
            const auto text=widen(row.name+" / "+row.kind);if(row.id==prior)selection=rendered_ids.size();
            rendered_ids.push_back(row.id);SendMessageW(get(Target),CB_ADDSTRING,0,reinterpret_cast<LPARAM>(text.c_str()));
        }
        if(!rendered_ids.empty())SendMessageW(get(Target),CB_SETCURSEL,selection,0);
    }
    bool choice_needed(){int id=command();return id==8||id==11||id==12||id==20||id==21||id==23||id==25;}
    std::string expected_argument_kind(){return command()==23?"device-admin":command()==25?"promotion":command()==8?"application":"database";}
    std::string selected_argument(){
        if(!choice_needed()||!argument_fresh()||argument_target!=selected_target()||argument_kind!=expected_argument_kind())return {};
        auto row=SendMessageW(get(Choice),CB_GETCURSEL,0,0);
        return row>=0&&static_cast<std::size_t>(row)<arguments.size()?arguments[static_cast<std::size_t>(row)].id:std::string{};
    }
    void render_arguments(){
        auto prior=selected_argument();SendMessageW(get(Choice),CB_RESETCONTENT,0,0);
        bool pick=choice_needed();ShowWindow(get(Choice),pick?SW_SHOW:SW_HIDE);ShowWindow(get(Argument),command()==3?SW_SHOW:SW_HIDE);
        if(pick&&argument_fresh()&&argument_target==selected_target()&&argument_kind==expected_argument_kind()){
            std::size_t selection=0;for(std::size_t i=0;i<arguments.size();++i){
                auto label=widen(arguments[i].label);if(arguments[i].id==prior)selection=i;
                SendMessageW(get(Choice),CB_ADDSTRING,0,reinterpret_cast<LPARAM>(label.c_str()));
            }
            if(!arguments.empty())SendMessageW(get(Choice),CB_SETCURSEL,selection,0);
        }
    }
    HWND get(Id id){return controls.at(id-Origin);}
    HWND add(Id id,const wchar_t* name,const wchar_t* value,DWORD style,int x,int y,int w,int h){
        HWND c=CreateWindowExW(0,name,value,WS_CHILD|WS_VISIBLE|style,x,y,w,h,window,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),instance,nullptr);
        if(!c)throw std::runtime_error("Control creation failed");
        controls.at(id-Origin)=c;SendMessageW(c,WM_SETFONT,reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)),TRUE);return c;
    }
    void label(const wchar_t* value,int y){
        auto c=CreateWindowExW(0,L"STATIC",value,WS_CHILD|WS_VISIBLE,12,y+3,150,24,window,nullptr,instance,nullptr);SendMessageW(c,WM_SETFONT,reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)),TRUE);
    }
    void edit(Id id,const wchar_t* name,int y,int limit,DWORD extra=0){label(name,y);auto c=add(id,L"EDIT",L"",WS_BORDER|WS_TABSTOP|ES_AUTOHSCROLL|extra,168,y,690,25);SendMessageW(c,EM_SETLIMITTEXT,limit,0);}
    void layout(){
        edit(Origin,L"Loopback HTTPS origin",12,64);edit(Org,L"Organization UUID",43,36);edit(Event,L"Event UUID",74,36);edit(Device,L"Device UUID",105,36);edit(Proof,L"Test owner MFA proof",136,4096,ES_PASSWORD);
        label(L"Registered target",220);add(Target,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,168,220,690,220);edit(Operation,L"Stable operation UUID",251,36);MoveWindow(get(Operation),168,251,540,25,TRUE);add(NewOp,L"BUTTON",L"New operation ID",BS_PUSHBUTTON|WS_TABSTOP,715,251,143,25);edit(Argument,L"Typed action input",282,128);add(Choice,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,168,282,690,200);
        add(Remember,L"BUTTON",L"Remember test proof",BS_AUTOCHECKBOX|WS_TABSTOP,168,167,177,25);
        add(Load,L"BUTTON",L"Use saved test proof",BS_AUTOCHECKBOX|WS_TABSTOP,355,167,175,25);
        add(Forget,L"BUTTON",L"Forget saved proof",BS_PUSHBUTTON|WS_TABSTOP,542,167,156,25);
        add(Connect,L"BUTTON",L"Enroll / sign in",BS_PUSHBUTTON|WS_TABSTOP,12,191,150,26);
        add(SignOut,L"BUTTON",L"Sign out",BS_PUSHBUTTON|WS_TABSTOP,168,191,130,26);
        add(Revoke,L"BUTTON",L"Revoke test device",BS_PUSHBUTTON|WS_TABSTOP,306,191,165,26);
        add(Import,L"BUTTON",L"Import signed owner bench",BS_PUSHBUTTON|WS_TABSTOP,480,191,235,26);
        auto group=add(Category,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP,12,313,145,200);
        for(const auto* label: {L"Overview",L"Servers",L"Applications",L"Databases",L"Updates",L"Level 0 (bound)"})SendMessageW(group,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(label));
        SendMessageW(group,CB_SETCURSEL,0,0);
        add(Command,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,165,313,337,200);
        render_commands();render_arguments();
        add(Run,L"BUTTON",L"Read / preview",BS_PUSHBUTTON|WS_TABSTOP,510,313,145,27);
        add(Approve,L"BUTTON",L"Approve preview",BS_PUSHBUTTON|WS_TABSTOP,663,313,150,27);
        add(Execute,L"BUTTON",L"Execute / reconcile exact",BS_PUSHBUTTON|WS_TABSTOP,12,347,220,28);
        add(PrepareBound,L"BUTTON",L"Prepare IPv6 device key",BS_PUSHBUTTON|WS_TABSTOP,240,347,220,28);
        add(ImportBound,L"BUTTON",L"Import approved IPv6 profile",BS_PUSHBUTTON|WS_TABSTOP,468,347,220,28);
        add(RegisteredMode,L"BUTTON",L"Registered status",BS_PUSHBUTTON|WS_TABSTOP,696,347,162,28);
        auto output=add(Output,L"EDIT",L"Disconnected. Isolated synthetic targets only. No production access.",WS_BORDER|WS_TABSTOP|ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL,12,384,846,260);
        SendMessageW(output,EM_SETLIMITTEXT,200000,0);buttons();
    }
    void buttons(){
        for(Id id:{Connect,Run,Approve,Execute,SignOut,Revoke,Forget,Origin,Org,Event,Device,Proof,Target,Operation,Argument,Command,Remember,Load,Import,NewOp,Category,Choice,PrepareBound,ImportBound,RegisteredMode})EnableWindow(get(id),!busy);
        if(bench_session||bound_profile){for(Id id:{Origin,Org,Event,Device,Remember,Load,Forget})EnableWindow(get(id),FALSE);}
        if(!busy){
            EnableWindow(get(Run),owner&&owner->active()&&(command()<22||bound_profile)&&(!choice_needed()||!selected_argument().empty()));
            if(choice_needed())EnableWindow(get(Choice),owner&&owner->active()&&argument_fresh()&&!arguments.empty());
            const bool bench_check=owner&&owner->bench_check_pending();
            if(bench_check&&(owner->pending_blocks_new()||input(Operation).empty()))SetWindowTextW(get(Operation),widen(owner->pending_operation()).c_str());
            SetWindowTextW(get(Execute),bench_check?L"Queue / reconcile exact":L"Execute / reconcile exact");
            EnableWindow(get(Approve),owner&&owner->can_approve()&&!pending_display.empty());
            EnableWindow(get(Execute),owner&&owner->can_execute()&&!pending_display.empty());
            EnableWindow(get(Revoke),owner!=nullptr);
        }
        if((bench_session||bound_profile)&&!profile_active()){for(Id id:{Connect,Run,Approve,Execute,Revoke})EnableWindow(get(id),FALSE);}
    }
    std::string input(Id id){int n=GetWindowTextLengthW(get(id));std::wstring text(static_cast<std::size_t>(n)+1,L'\0');GetWindowTextW(get(id),text.data(),n+1);text.resize(n);auto result=narrow(text);if(!text.empty())SecureZeroMemory(text.data(),text.size()*sizeof(wchar_t));return result;}
    bool checked(Id id){return SendMessageW(get(id),BM_GETCHECK,0,0)==BST_CHECKED;}
    Scope scope(){return {input(Org),input(Event),input(Device)};}
    void show(const std::wstring& text){SetWindowTextW(get(Output),text.c_str());}
    void start(std::function<std::wstring()> task){
        if(busy)return;
        busy=true;buttons();show(L"Working... wait for the verified result.");
        worker=std::thread([this,task=std::move(task)]{
            std::wstring* result=nullptr;
            try{result=new std::wstring(task());}catch(...){result=new std::wstring(L"Denied, expired, or unavailable. For an interrupted approved operation, reconcile the same operation; do not create a replacement automatically.");}
            PostMessageW(window,Finished,0,reinterpret_cast<LPARAM>(result));
        });
    }
    void finish(LPARAM result){
        std::unique_ptr<std::wstring> text(reinterpret_cast<std::wstring*>(result));if(worker.joinable())worker.join();busy=false;render_targets();render_arguments();buttons();
        if((bench_session||bound_profile)&&!profile_active()){pending_display.clear();owner.reset();recovery.reset();transport.reset();targets.clear();clear_arguments();render_targets();render_arguments();buttons();show(L"Signed test profile expired. Import a fresh profile.");}
        else if(text)show(*text);
        if(closing){if(owner){start([this]{owner->sign_out();owner.reset();recovery.reset();transport.reset();return L"Signed out.";});}else DestroyWindow(window);}
    }
    std::string check_update(bool stage){
        if(bound_profile)return "No signed native update offer on the registered device test fixture.";
        if(!bench_session)return stage?lfc_fixture_update_stage():lfc_fixture_update_check();
        if(!bench_session->profile().update)return "Imported profile has no signed update channel. Import a fresh v2 test profile.";
        lfc::update::BenchOfferSource source(*bench_session,bench::wall_seconds,bench::monotonic_millis);lfc::update::CngP256 crypto;
        if(stage){auto store=lfc::update::native_test_stage_store("owner-windows");auto r=source.stage_bound(*store,crypto,crypto);
            return "Synthetic fixture baseline: dev.0\nStaging: "+r.status+"\nArtifact: "+r.name+"\nVersion: "+r.version+"\nNo installation.";}
        auto r=source.check_bound(crypto);return "Synthetic fixture baseline: dev.0\nVerified offer: "+r.version+"\n"+r.status+"\nSequence: "+std::to_string(r.sequence)+"\nNo installation.";
    }
    void do_command(Id id){
        if(busy)return;
        if(id==RegisteredMode){if(owner){show(L"Sign out before switching workspaces.");return;}exit_code=open_registered_workspace;DestroyWindow(window);return;}
        if(id==PrepareBound){
            if(owner){show(L"Sign out before preparing a device.");return;}
            start([]{return widen(public_enrollment_records(prepare_bound_device()));});return;
        }
        if(id==ImportBound){
            if(owner){show(L"Sign out before choosing another device profile.");return;}
            auto raw=bench::choose_public_profile_file(window);if(raw.empty())return;
            auto row=parse_json(raw).as<Object>();auto claimed=row.at("ca_sha256").as<std::string>();
            if(claimed.size()!=64||claimed.find_first_not_of("0123456789abcdef")!=std::string::npos)throw std::runtime_error("Invalid fingerprint");
            auto expected=bench::confirm_public_fingerprint(window,claimed);if(expected.empty())return;
            auto candidate=std::make_shared<BoundProfile>(parse_bound_profile(raw,expected,native_sha256));
            auto local=load_bound_device(candidate->device);
            if(native_sha256(local.key->public_spki())!=candidate->key_sha)throw std::runtime_error("Approved local key mismatch");
            (void)native_ca_spki_pin(candidate->ca_der);
            bench_session.reset();bound_profile=std::move(candidate);expired_displayed=false;pending_display.clear();targets.clear();clear_arguments();render_targets();render_arguments();
            SetWindowTextW(get(Origin),widen(bound_profile->origin).c_str());SetWindowTextW(get(Org),widen(bound_profile->org).c_str());
            SetWindowTextW(get(Event),widen(bound_profile->event).c_str());SetWindowTextW(get(Device),widen(bound_profile->device).c_str());SetWindowTextW(get(Proof),L"");
            SendMessageW(get(Remember),BM_SETCHECK,BST_UNCHECKED,0);SendMessageW(get(Load),BM_SETCHECK,BST_UNCHECKED,0);
            buttons();show(L"Registered owner key and IPv6 public profile verified. Enter a current synthetic owner MFA proof and sign in; no bearer-only fallback.");return;
        }
        if(id==Import){
            if(owner){show(L"Sign out before choosing a different signed profile.");return;}
            auto imported=bench::import_profile(window,"owner-windows");if(!imported)return;
            bound_profile.reset();bench_session=std::move(imported);expired_displayed=false;pending_display.clear();targets.clear();clear_arguments();render_targets();render_arguments();
            const auto& p=bench_session->profile();SetWindowTextW(get(Origin),widen(p.origin("owner")).c_str());SetWindowTextW(get(Org),widen(p.org).c_str());
            SetWindowTextW(get(Event),widen(p.event).c_str());SetWindowTextW(get(Device),widen(p.device).c_str());SetWindowTextW(get(Proof),L"");
            SendMessageW(get(Remember),BM_SETCHECK,BST_UNCHECKED,0);SendMessageW(get(Load),BM_SETCHECK,BST_UNCHECKED,0);
            buttons();show(L"Signed owner-only profile verified. Refresh the synthetic owner proof locally on Pi, enter it and enroll / sign in. No global trust or stored proof.");return;
        }
        if((bench_session||bound_profile)&&!profile_active()&&id!=SignOut){buttons();show(L"Signed test profile expired. Import a fresh profile.");return;}
        if(id==NewOp){
            if(owner&&owner->pending_blocks_new()){show(L"Keep the existing operation ID until its approved or uncertain result is reconciled.");return;}
            pending_display.clear();
            GUID g{};wchar_t value[40]{};
            if(FAILED(CoCreateGuid(&g))||StringFromGUID2(g,value,40)!=39)throw std::runtime_error("Operation ID unavailable");
            std::wstring id_text(value+1,36);for(auto& c:id_text)if(c>=L'A'&&c<=L'F')c+=L'a'-L'A';
            SetWindowTextW(get(Operation),id_text.c_str());buttons();return;
        }
        if(id==Connect){
            pending_display.clear();auto s=scope();auto origin=input(Origin);auto proof=input(Proof);SetWindowTextW(get(Proof),L"");bool load=!bench_session&&!bound_profile&&checked(Load),save=!bench_session&&!bound_profile&&checked(Remember);auto profile=bench_session;auto bound=bound_profile;
            start([this,s,origin,proof=std::move(proof),load,save,profile,bound]()mutable{
                if(owner){owner->sign_out();owner.reset();recovery.reset();transport.reset();}targets.clear();clear_arguments();
                if(load){wipe(proof);proof=load_test_proof(s);}
                std::unique_ptr<Transport> connection;
                if(bound){auto key=load_bound_device(bound->device).key;connection=std::make_unique<BoundDeviceTransport>(*bound,key,native_sha256,native_ca_spki_pin(bound->ca_der));}
                else if(profile)connection=std::make_unique<BenchTransport>(profile);else connection=std::make_unique<WinHttpTransport>(origin);
                auto user=std::make_unique<OwnerClient>(*connection,s,proof);
                try{user->enroll();auto status=user->open();
                    try{recovery=owner_operation_vault(s,bound?bound->ca_sha:(profile?profile->profile().fingerprint:origin));}catch(...){recovery.reset();}
                    user->attach_recovery(recovery.get());
                    pending_display=widen(user->pending_summary());
                    load_targets(user->targets());if(save)save_test_proof(s,proof);wipe(proof);transport=std::move(connection);owner=std::move(user);connected_scope=s;return widen(encode_json(status))+L"\r\n"+pending_display;}
                catch(...){user->sign_out();recovery.reset();wipe(proof);throw;}
            });return;
        }
        if(id==Forget){auto s=scope();start([s]{forget_test_proof(s);return L"Saved test proof removed.";});return;}
        if(id==SignOut||id==Revoke){
            if(owner&&owner->pending_blocks_new()&&MessageBoxW(window,L"An approved or uncertain operation still needs reconciliation. Keep its stable operation UUID. Really leave this session?",L"Unresolved operation",MB_YESNO|MB_ICONWARNING)!=IDYES)return;
            SetWindowTextW(get(Proof),L"");pending_display.clear();
            if(id==Revoke&&MessageBoxW(window,L"Revoke this synthetic owner device?",L"Confirm test revoke",MB_YESNO|MB_ICONWARNING)!=IDYES)return;
            start([this,id]{if(owner){owner->sign_out(id==Revoke);owner.reset();recovery.reset();transport.reset();if(id==Revoke&&!bench_session&&!bound_profile)forget_test_proof(connected_scope);}targets.clear();clear_arguments();return L"Local session cleared. A disconnected revoke is not confirmation of server revocation.";});return;
        }
        if(id==Approve||id==Execute){
            if(pending_display.empty()){show(L"Select and preview an exact typed operation first.");return;}
            const bool bench_check=owner&&owner->bench_check_pending();
            if(bench_check&&id==Approve)return;
            auto question=(bench_check?std::wstring(L"Queue or reconcile this exact earlier ordinary approved-CI bench check? No activation or Actions dispatch authorization.\r\n"):id==Approve?std::wstring(L"Approve the exact test operation below?\r\n"):std::wstring(L"Execute or reconcile this exact approved test operation?\r\n"))+pending_display;
            if(MessageBoxW(window,question.c_str(),L"Separate owner decision",MB_YESNO|MB_ICONQUESTION)!=IDYES)return;
            start([this,id]{if(!owner)throw std::runtime_error("Sign in required");if(id==Approve)owner->step_up();
                try{auto result=owner->bench_check_pending()?owner->bench_check_queue():id==Approve?owner->approve():owner->execute();pending_display=widen(owner->pending_summary());if(id==Execute)clear_arguments();return pending_display+(owner->bench_check_pending()?L"\r\nQueue receipt only; no activation or Actions dispatch authorized.":L"")+L"\r\n"+widen(encode_json(result));}
                catch(...){pending_display=widen(owner->pending_summary());throw;}});return;
        }
        if(id!=Run)return;
        int selection=command();
        if(selection==17&&MessageBoxW(window,L"Verify and stage the exact signed owner TEST EXE? No installation or execution.",L"Stage test package",MB_YESNO|MB_ICONQUESTION)!=IDYES)return;
        auto target=selected_target(),op=input(Operation),arg=choice_needed()?selected_argument():selection==3?input(Argument):std::string{};
        if(selection>=22&&!bound_profile){show(L"Level 0 requires registered IPv6 owner key profile.");return;}
        if(choice_needed()&&arg.empty()){show(L"Read the owning status or Level 0 list first, then select an exact operation.");return;}
        if(((selection>=1&&selection<=12)||(selection>=18&&selection<=21))&&target.empty()){show(L"Select a registered target first.");return;}
        start([this,selection,target,op,arg]{if(!owner)throw std::runtime_error("Sign in required");Json value;
            bool is_preview=(selection>=4&&selection<=6)||selection==8||(selection>=10&&selection<=12)||(selection>=18&&selection<=21)||selection==23||selection==25||selection==26;
            if(is_preview&&!owner->pending_blocks_new())pending_display.clear();

            switch(selection){
            case 0:value=owner->targets();load_targets(value);break;case 1:value=owner->target_status(target);break;case 2:return widen(owner->server_diagnostics_display(target));
            case 3:{auto comma=arg.find(',');if(comma==std::string::npos)throw std::invalid_argument("Two numeric fields required");
                std::size_t a=0,b=0;auto first=arg.substr(0,comma),second=arg.substr(comma+1);auto interval=std::stoll(first,&a),timeout=std::stoll(second,&b);
                if(a!=first.size()||b!=second.size())throw std::invalid_argument("Malformed config");value=owner->server_config(target,interval,timeout);break;}
            case 4:case 5:case 6:value=owner->server_preview(op,target,selection==4?"start":selection==5?"stop":"restart");break;
            case 7:{clear_arguments();auto view=presentation::application(owner->application_status(target));arguments=std::move(view.choices);argument_target=target;argument_kind="application";argument_until=std::chrono::steady_clock::now()+std::chrono::seconds(30);return widen(view.text);}
            case 8:if(!argument_fresh())throw std::runtime_error("Current candidate selection expired");clear_arguments();value=owner->application_preview(op,target,arg);break;
            case 9:{clear_arguments();auto view=presentation::database(owner->database_status(target));arguments=std::move(view.choices);argument_target=target;argument_kind="database";argument_until=std::chrono::steady_clock::now()+std::chrono::seconds(30);return widen(view.text);}
            case 10:clear_arguments();value=owner->database_preview(op,target,"backup",{});break;
            case 18:case 19:clear_arguments();value=owner->database_preview(op,target,selection==18?"create":"update",std::nullopt);break;
            case 11:case 12:case 20:case 21:if(!argument_fresh())throw std::runtime_error("Current backup selection expired");clear_arguments();value=owner->database_preview(op,target,selection==11?"restore":selection==12?"migrate":selection==20?"reset":"delete",arg);break;
            case 22:case 24:{
                clear_arguments();auto listing=selection==22?owner->device_admin_list():owner->promotion_list();
                for(auto& row:listing.options)arguments.push_back({row.action+":"+row.target,row.label});
                argument_kind=selection==22?"device-admin":"promotion";argument_target=target;argument_until=std::chrono::steady_clock::now()+std::chrono::seconds(30);return widen(listing.text);}
            case 23:case 25:{
                if(!argument_fresh())throw std::runtime_error("Level 0 selection expired");
                auto separator=arg.find(':');if(separator==std::string::npos)throw std::invalid_argument("Invalid typed selection");
                clear_arguments();value=owner->level0_preview(op,arg.substr(0,separator),arg.substr(separator+1));break;}
            case 26:{auto request=owner->bench_check_pending()&&owner->pending_blocks_new()?owner->pending_operation():op;value=owner->bench_check_review(request);break;}
            case 13:value=owner->status();break;case 14:return widen(presentation::summary(owner->summary_status()));case 15:return widen(owner->update_status());case 16:return widen(check_update(false));case 17:return widen(check_update(true));default:throw std::invalid_argument("Select typed command");
            }auto rendered=widen(encode_json(value));if(is_preview){pending_display=widen(owner->pending_summary());return pending_display+((selection==23||selection==25)?L"\r\nExact reviewed plan:\r\n"+widen(encode_json(value.as<Object>().at("plan"))):L"");}return rendered;});
    }
};
LRESULT CALLBACK window_proc(HWND hwnd,UINT message,WPARAM wparam,LPARAM lparam){
    auto* w=reinterpret_cast<Workspace*>(GetWindowLongPtrW(hwnd,GWLP_USERDATA));
    try{
        if(message==WM_NCCREATE){auto* create=reinterpret_cast<CREATESTRUCTW*>(lparam);w=static_cast<Workspace*>(create->lpCreateParams);w->window=hwnd;SetWindowLongPtrW(hwnd,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(w));return TRUE;}
        if(!w)return DefWindowProcW(hwnd,message,wparam,lparam);
        switch(message){
        case WM_CREATE:w->layout();SetTimer(hwnd,1,500,nullptr);return 0;
        case WM_TIMER:if(!w->busy&&(w->bench_session||w->bound_profile)&&!w->profile_active()&&!w->expired_displayed){w->expired_displayed=true;w->pending_display.clear();w->owner.reset();w->recovery.reset();w->transport.reset();w->targets.clear();w->clear_arguments();w->render_targets();w->render_arguments();SetWindowTextW(w->get(Proof),L"");w->buttons();w->show(L"Signed owner test profile expired. Import a fresh profile.");}
            else if(!w->busy&&w->owner&&!w->owner->active()){w->pending_display.clear();w->owner.reset();w->recovery.reset();w->transport.reset();w->targets.clear();w->clear_arguments();w->render_targets();w->render_arguments();w->buttons();w->show(L"Owner session expired. Reconnect with a fresh proof and reconcile any retained exact operation.");}
            else if(!w->busy&&!w->argument_kind.empty()&&!w->argument_fresh()){w->clear_arguments();w->render_arguments();w->buttons();w->show(L"Owning resource report expired. Refresh status before selecting a candidate or backup.");}return 0;
        case WM_COMMAND:
            if(HIWORD(wparam)==BN_CLICKED)w->do_command(static_cast<Id>(LOWORD(wparam)));
            else if(!w->busy&&HIWORD(wparam)==CBN_SELCHANGE){
                if(LOWORD(wparam)==Category){w->clear_arguments();w->render_commands();w->render_targets();w->render_arguments();w->buttons();}
                else if(LOWORD(wparam)==Target){w->clear_arguments();w->render_arguments();w->buttons();}
                else if(LOWORD(wparam)==Command){w->render_arguments();w->buttons();}
            }
            return 0;
        case Finished:w->finish(lparam);return 0;
        case WM_SIZE:if(w->get(Output)&&wparam!=SIZE_MINIMIZED)MoveWindow(w->get(Output),12,384,std::max(250,static_cast<int>(LOWORD(lparam))-24),std::max(80,static_cast<int>(HIWORD(lparam))-398),TRUE);return 0;
        case WM_GETMINMAXINFO:{auto* mm=reinterpret_cast<MINMAXINFO*>(lparam);mm->ptMinTrackSize={905,640};return 0;}
        case WM_CLOSE:w->closing=true;if(!w->busy){if(w->owner)w->start([w]{w->owner->sign_out();w->owner.reset();w->recovery.reset();w->transport.reset();return L"Signed out";});else DestroyWindow(hwnd);}return 0;
        case WM_DESTROY:KillTimer(hwnd,1);PostQuitMessage(w->exit_code);return 0;
        }
    }catch(...){if(w&&w->get(Output))w->show(L"Invalid fixture input or unavailable control.");if(message==WM_CREATE)return -1;}
    return DefWindowProcW(hwnd,message,wparam,lparam);
}
}
int run_workspace(HINSTANCE instance){
    Workspace w;w.instance=instance;WNDCLASSW klass{};klass.lpfnWndProc=window_proc;klass.hInstance=instance;klass.hCursor=LoadCursorW(nullptr,IDC_ARROW);klass.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_WINDOW+1);klass.lpszClassName=L"LFCOwnerWorkspace";
    if(!RegisterClassW(&klass)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)return 2;
    HWND hwnd=CreateWindowExW(0,klass.lpszClassName,identity::legacy_title,WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,920,720,nullptr,nullptr,instance,&w);
    if(!hwnd)return 2;ShowWindow(hwnd,SW_SHOW);UpdateWindow(hwnd);
    MSG msg{};while(GetMessageW(&msg,nullptr,0,0)>0){if(!IsDialogMessageW(hwnd,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
    if(w.worker.joinable())w.worker.join();return static_cast<int>(msg.wParam);
}
}
