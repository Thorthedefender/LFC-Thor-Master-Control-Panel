#include "workspace.hpp"
#include "secure_transport.hpp"
#include "bench_transport.hpp"
#include <set>
#include <objbase.h>
#include "vault.hpp"
#include "operation_vault.hpp"
#include "../api/client.hpp"
#include "fixture_update_config.hpp"
#include <memory>
#include <thread>
#include <functional>
#include <stdexcept>
#include <array>
#include <algorithm>
namespace lfc::owner {
namespace {
constexpr UINT Finished=WM_APP+1;
enum Id{Origin=100,Org,Event,Device,Proof,Target,Operation,Argument,Command,Connect,Run,Approve,Execute,SignOut,Revoke,Remember,Load,Forget,Output,Import,NewOp};
constexpr std::array<const wchar_t*,18> choices={L"List registered targets",L"Target health / version",L"Server diagnostics",L"Server config preview (interval,timeout)",L"Server start preview",L"Server stop preview",L"Server restart preview",L"Application status",L"Application update preview (candidate SHA-256)",L"Database status",L"Database backup preview",L"Database restore preview (snapshot UUID)",L"Database migration preview (snapshot UUID)",L"Refresh owner session",L"Ecosystem summary (read-only)",L"Host updater status (read-only)",L"Check signed owner update offer",L"Stage signed owner TEST EXE"};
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
    HWND window=nullptr;HINSTANCE instance=nullptr;std::array<HWND,21> controls{};
    std::unique_ptr<Transport> transport;std::shared_ptr<bench::BenchTls> bench_session;std::unique_ptr<OwnerClient> owner;std::unique_ptr<OperationJournal> recovery;Scope connected_scope;
    struct TargetChoice{std::string id,kind,name;};
    std::vector<TargetChoice> targets;std::vector<std::string> rendered_ids;bool expired_displayed=false;
    std::thread worker;bool busy=false,closing=false;std::wstring pending_display;
    bool profile_active(){return !bench_session||bench_session->active(bench::wall_seconds(),bench::monotonic_millis());}
    void load_targets(const Json& result){
        const auto& rows=result.as<Object>().at("targets").as<Array>();
        if(rows.size()>100)throw std::runtime_error("Target count exceeded");
        std::vector<TargetChoice> found;std::set<std::string> unique;
        for(const auto& row:rows){
            const auto& o=row.as<Object>();auto id=o.at("target_id").as<std::string>(),kind=o.at("kind").as<std::string>(),name=o.at("name").as<std::string>();
            if(!uuid(id)||name.empty()||name.size()>128||kind.size()>32||!unique.insert(id).second)throw std::runtime_error("Invalid registered target");
            found.push_back({std::move(id),std::move(kind),std::move(name)});
        }
        targets=std::move(found);
    }
    void render_targets(){
        auto current=SendMessageW(get(Target),CB_GETCURSEL,0,0);
        auto prior=current>=0&&static_cast<std::size_t>(current)<rendered_ids.size()?rendered_ids[static_cast<std::size_t>(current)]:std::string{};
        rendered_ids.clear();SendMessageW(get(Target),CB_RESETCONTENT,0,0);std::size_t selection=0;
        for(const auto& row:targets){const auto text=widen(row.name+" / "+row.kind);if(row.id==prior)selection=rendered_ids.size();rendered_ids.push_back(row.id);SendMessageW(get(Target),CB_ADDSTRING,0,reinterpret_cast<LPARAM>(text.c_str()));}
        if(!targets.empty())SendMessageW(get(Target),CB_SETCURSEL,selection,0);
    }
    std::string selected_target(){
        auto row=SendMessageW(get(Target),CB_GETCURSEL,0,0);
        return row>=0&&static_cast<std::size_t>(row)<targets.size()?targets[static_cast<std::size_t>(row)].id:std::string{};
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
        label(L"Registered target",220);add(Target,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,168,220,690,220);edit(Operation,L"Stable operation UUID",251,36);MoveWindow(get(Operation),168,251,540,25,TRUE);add(NewOp,L"BUTTON",L"New operation ID",BS_PUSHBUTTON|WS_TABSTOP,715,251,143,25);edit(Argument,L"Action argument",282,128);
        add(Remember,L"BUTTON",L"Remember test proof",BS_AUTOCHECKBOX|WS_TABSTOP,168,167,177,25);
        add(Load,L"BUTTON",L"Use saved test proof",BS_AUTOCHECKBOX|WS_TABSTOP,355,167,175,25);
        add(Forget,L"BUTTON",L"Forget saved proof",BS_PUSHBUTTON|WS_TABSTOP,542,167,156,25);
        add(Connect,L"BUTTON",L"Enroll / sign in",BS_PUSHBUTTON|WS_TABSTOP,12,191,150,26);
        add(SignOut,L"BUTTON",L"Sign out",BS_PUSHBUTTON|WS_TABSTOP,168,191,130,26);
        add(Revoke,L"BUTTON",L"Revoke test device",BS_PUSHBUTTON|WS_TABSTOP,306,191,165,26);
        add(Import,L"BUTTON",L"Import signed owner bench",BS_PUSHBUTTON|WS_TABSTOP,480,191,235,26);
        auto combo=add(Command,L"COMBOBOX",L"",CBS_DROPDOWNLIST|WS_TABSTOP|WS_VSCROLL,12,313,490,200);
        for(auto choice:choices)SendMessageW(combo,CB_ADDSTRING,0,reinterpret_cast<LPARAM>(choice));
        SendMessageW(combo,CB_SETCURSEL,0,0);
        add(Run,L"BUTTON",L"Read / preview",BS_PUSHBUTTON|WS_TABSTOP,510,313,145,27);
        add(Approve,L"BUTTON",L"Approve preview",BS_PUSHBUTTON|WS_TABSTOP,663,313,150,27);
        add(Execute,L"BUTTON",L"Execute / reconcile exact",BS_PUSHBUTTON|WS_TABSTOP,12,347,220,28);
        auto output=add(Output,L"EDIT",L"Disconnected. Isolated synthetic targets only. No production access.",WS_BORDER|WS_TABSTOP|ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL,12,384,846,260);
        SendMessageW(output,EM_SETLIMITTEXT,200000,0);buttons();
    }
    void buttons(){
        for(Id id:{Connect,Run,Approve,Execute,SignOut,Revoke,Forget,Origin,Org,Event,Device,Proof,Target,Operation,Argument,Command,Remember,Load,Import,NewOp})EnableWindow(get(id),!busy);
        if(bench_session){for(Id id:{Origin,Org,Event,Device,Remember,Load,Forget})EnableWindow(get(id),FALSE);}
        if(!busy){
            EnableWindow(get(Run),owner!=nullptr);
            EnableWindow(get(Approve),owner&&owner->can_approve()&&!pending_display.empty());
            EnableWindow(get(Execute),owner&&owner->can_execute()&&!pending_display.empty());
            EnableWindow(get(Revoke),owner!=nullptr);
        }
        if(bench_session&&!profile_active()){for(Id id:{Connect,Run,Approve,Execute,Revoke})EnableWindow(get(id),FALSE);}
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
        std::unique_ptr<std::wstring> text(reinterpret_cast<std::wstring*>(result));if(worker.joinable())worker.join();busy=false;buttons();render_targets();
        if(bench_session&&!profile_active()){pending_display.clear();owner.reset();recovery.reset();transport.reset();targets.clear();render_targets();buttons();show(L"Signed test profile expired. Import a fresh profile.");}
        else if(text)show(*text);
        if(closing){if(owner){start([this]{owner->sign_out();owner.reset();recovery.reset();transport.reset();return L"Signed out.";});}else DestroyWindow(window);}
    }
    void do_command(Id id){
        if(busy)return;
        if(id==Import){
            if(owner){show(L"Sign out before choosing a different signed profile.");return;}
            auto imported=bench::import_profile(window,"owner-windows");if(!imported)return;
            bench_session=std::move(imported);expired_displayed=false;pending_display.clear();targets.clear();render_targets();
            const auto& p=bench_session->profile();SetWindowTextW(get(Origin),widen(p.origin("owner")).c_str());SetWindowTextW(get(Org),widen(p.org).c_str());
            SetWindowTextW(get(Event),widen(p.event).c_str());SetWindowTextW(get(Device),widen(p.device).c_str());SetWindowTextW(get(Proof),L"");
            SendMessageW(get(Remember),BM_SETCHECK,BST_UNCHECKED,0);SendMessageW(get(Load),BM_SETCHECK,BST_UNCHECKED,0);
            buttons();show(L"Signed owner-only profile verified. Refresh the synthetic owner proof locally on Pi, enter it and enroll / sign in. No global trust or stored proof.");return;
        }
        if(bench_session&&!profile_active()&&id!=SignOut){buttons();show(L"Signed test profile expired. Import a fresh profile.");return;}
        if(id==NewOp){
            if(owner&&owner->pending_blocks_new()){show(L"Keep the existing operation ID until its approved or uncertain result is reconciled.");return;}
            pending_display.clear();
            GUID g{};wchar_t value[40]{};
            if(FAILED(CoCreateGuid(&g))||StringFromGUID2(g,value,40)!=39)throw std::runtime_error("Operation ID unavailable");
            std::wstring id_text(value+1,36);for(auto& c:id_text)if(c>=L'A'&&c<=L'F')c+=L'a'-L'A';
            SetWindowTextW(get(Operation),id_text.c_str());buttons();return;
        }
        if(id==Connect){
            pending_display.clear();auto s=scope();auto origin=input(Origin);auto proof=input(Proof);SetWindowTextW(get(Proof),L"");bool load=!bench_session&&checked(Load),save=!bench_session&&checked(Remember);auto profile=bench_session;
            start([this,s,origin,proof=std::move(proof),load,save,profile]()mutable{
                if(owner){owner->sign_out();owner.reset();recovery.reset();transport.reset();}targets.clear();
                if(load){wipe(proof);proof=load_test_proof(s);}
                std::unique_ptr<Transport> connection;
                if(profile)connection=std::make_unique<BenchTransport>(profile);else connection=std::make_unique<WinHttpTransport>(origin);
                auto user=std::make_unique<OwnerClient>(*connection,s,proof);
                try{user->enroll();auto status=user->open();
                    try{recovery=owner_operation_vault(s,profile?profile->profile().fingerprint:origin);}catch(...){recovery.reset();}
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
            start([this,id]{if(owner){owner->sign_out(id==Revoke);owner.reset();recovery.reset();transport.reset();if(id==Revoke&&!bench_session)forget_test_proof(connected_scope);}targets.clear();return L"Local session cleared. A disconnected revoke is not confirmation of server revocation.";});return;
        }
        if(id==Approve||id==Execute){
            if(pending_display.empty()){show(L"Select and preview an exact typed operation first.");return;}
            auto question=(id==Approve?std::wstring(L"Approve the exact test operation below?\r\n"):std::wstring(L"Execute or reconcile this exact approved test operation?\r\n"))+pending_display;
            if(MessageBoxW(window,question.c_str(),L"Separate owner decision",MB_YESNO|MB_ICONQUESTION)!=IDYES)return;
            start([this,id]{if(!owner)throw std::runtime_error("Sign in required");if(id==Approve)owner->step_up();
                try{auto result=id==Approve?owner->approve():owner->execute();pending_display=widen(owner->pending_summary());return widen(encode_json(result));}
                catch(...){pending_display=widen(owner->pending_summary());throw;}});return;
        }
        if(id!=Run)return;
        int selection=static_cast<int>(SendMessageW(get(Command),CB_GETCURSEL,0,0));
        if(selection==17&&MessageBoxW(window,L"Verify and stage the exact signed owner TEST EXE? No installation or execution.",L"Stage test package",MB_YESNO|MB_ICONQUESTION)!=IDYES)return;
        auto target=selected_target(),op=input(Operation),arg=input(Argument);
        start([this,selection,target,op,arg]{if(!owner)throw std::runtime_error("Sign in required");Json value;
            bool is_preview=(selection>=4&&selection<=6)||selection==8||(selection>=10&&selection<=12);
            if(is_preview&&!owner->pending_blocks_new())pending_display.clear();

            switch(selection){
            case 0:value=owner->targets();load_targets(value);break;case 1:value=owner->target_status(target);break;case 2:value=owner->server_diagnostics(target);break;
            case 3:{auto comma=arg.find(',');if(comma==std::string::npos)throw std::invalid_argument("Two numeric fields required");
                std::size_t a=0,b=0;auto first=arg.substr(0,comma),second=arg.substr(comma+1);auto interval=std::stoll(first,&a),timeout=std::stoll(second,&b);
                if(a!=first.size()||b!=second.size())throw std::invalid_argument("Malformed config");value=owner->server_config(target,interval,timeout);break;}
            case 4:case 5:case 6:value=owner->server_preview(op,target,selection==4?"start":selection==5?"stop":"restart");break;
            case 7:value=owner->application_status(target);break;case 8:value=owner->application_preview(op,target,arg);break;
            case 9:value=owner->database_status(target);break;case 10:value=owner->database_preview(op,target,"backup",{});break;
            case 11:case 12:value=owner->database_preview(op,target,selection==11?"restore":"migrate",arg);break;
            case 13:value=owner->status();break;case 14:value=owner->summary_status();break;case 15:return widen(owner->update_status());case 16:return widen(lfc_fixture_update_check());case 17:return widen(lfc_fixture_update_stage());default:throw std::invalid_argument("Select typed command");
            }auto rendered=widen(encode_json(value));if(is_preview)pending_display=rendered;return rendered;});
    }
};
LRESULT CALLBACK window_proc(HWND hwnd,UINT message,WPARAM wparam,LPARAM lparam){
    auto* w=reinterpret_cast<Workspace*>(GetWindowLongPtrW(hwnd,GWLP_USERDATA));
    try{
        if(message==WM_NCCREATE){auto* create=reinterpret_cast<CREATESTRUCTW*>(lparam);w=static_cast<Workspace*>(create->lpCreateParams);w->window=hwnd;SetWindowLongPtrW(hwnd,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(w));return TRUE;}
        if(!w)return DefWindowProcW(hwnd,message,wparam,lparam);
        switch(message){
        case WM_CREATE:w->layout();SetTimer(hwnd,1,500,nullptr);return 0;
        case WM_TIMER:if(!w->busy&&w->bench_session&&!w->profile_active()&&!w->expired_displayed){w->expired_displayed=true;w->pending_display.clear();w->owner.reset();w->recovery.reset();w->transport.reset();w->targets.clear();w->render_targets();SetWindowTextW(w->get(Proof),L"");w->buttons();w->show(L"Signed owner test profile expired. Import a fresh profile.");}return 0;
        case WM_COMMAND:if(HIWORD(wparam)==BN_CLICKED)w->do_command(static_cast<Id>(LOWORD(wparam)));return 0;
        case Finished:w->finish(lparam);return 0;
        case WM_SIZE:if(w->get(Output)&&wparam!=SIZE_MINIMIZED)MoveWindow(w->get(Output),12,384,std::max(250,static_cast<int>(LOWORD(lparam))-24),std::max(80,static_cast<int>(HIWORD(lparam))-398),TRUE);return 0;
        case WM_GETMINMAXINFO:{auto* mm=reinterpret_cast<MINMAXINFO*>(lparam);mm->ptMinTrackSize={905,640};return 0;}
        case WM_CLOSE:w->closing=true;if(!w->busy){if(w->owner)w->start([w]{w->owner->sign_out();w->owner.reset();w->recovery.reset();w->transport.reset();return L"Signed out";});else DestroyWindow(hwnd);}return 0;
        case WM_DESTROY:KillTimer(hwnd,1);PostQuitMessage(0);return 0;
        }
    }catch(...){if(w&&w->get(Output))w->show(L"Invalid fixture input or unavailable control.");if(message==WM_CREATE)return -1;}
    return DefWindowProcW(hwnd,message,wparam,lparam);
}
}
int run_workspace(HINSTANCE instance){
    Workspace w;w.instance=instance;WNDCLASSW klass{};klass.lpfnWndProc=window_proc;klass.hInstance=instance;klass.hCursor=LoadCursorW(nullptr,IDC_ARROW);klass.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_WINDOW+1);klass.lpszClassName=L"LFCOwnerWorkspace";
    if(!RegisterClassW(&klass))return 2;
    HWND hwnd=CreateWindowExW(0,klass.lpszClassName,L"LFC Thor Master Control Panel | Isolated test only",WS_OVERLAPPEDWINDOW,CW_USEDEFAULT,CW_USEDEFAULT,920,720,nullptr,nullptr,instance,&w);
    if(!hwnd)return 2;ShowWindow(hwnd,SW_SHOW);UpdateWindow(hwnd);
    MSG msg{};while(GetMessageW(&msg,nullptr,0,0)>0){if(!IsDialogMessageW(hwnd,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
    if(w.worker.joinable())w.worker.join();return static_cast<int>(msg.wParam);
}
}
