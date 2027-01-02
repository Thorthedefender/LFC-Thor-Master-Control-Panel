#include "../api/client_identity.hpp"
#include "registered_workspace.hpp"
#include "bound_device_key.hpp"
#include "operation_vault.hpp"
#include <objbase.h>
#include "../bench/bench_import.hpp"
#include "../api/client.hpp"
#include "../connector/bound_transport.hpp"
#include <algorithm>
#include <array>
#include <chrono>
#include <functional>
#include <memory>
#include <stdexcept>
#include <thread>

namespace lfc::owner {
namespace {
constexpr wchar_t RegistryPath[]=L"Software\\LFC\\MasterOwner\\RegisteredStatusTest";
constexpr wchar_t ProfileValue[]=L"ApprovedPublicRecord";
constexpr UINT Finished=WM_APP+9;
constexpr DWORD MaxRecord=65536;
enum Id{Import=100,Prepare,Forget,Legacy,Password,Otp,Login,Refresh,Diagnostics,SignOut,ReviewCheck,QueueCheck,Reports,StoreInventory,ProfileLabel,Output};

[[noreturn]] void deny(){throw std::runtime_error("Registered owner trust or status denied");}
std::wstring widen(std::string_view text){
    if(text.empty())return {};
    int n=MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),nullptr,0);
    if(n<=0)deny();
    std::wstring result(static_cast<std::size_t>(n),L'\0');
    if(MultiByteToWideChar(CP_UTF8,MB_ERR_INVALID_CHARS,text.data(),static_cast<int>(text.size()),result.data(),n)!=n)deny();
    return result;
}
std::string typed_secret(HWND field){
    int n=GetWindowTextLengthW(field);if(n<0||n>256)deny();
    std::wstring wide(static_cast<std::size_t>(n)+1,L'\0');
    GetWindowTextW(field,wide.data(),n+1);SetWindowTextW(field,L"");
    int count=n?WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide.data(),n,nullptr,0,nullptr,nullptr):0;
    if(n&&count<=0){SecureZeroMemory(wide.data(),wide.size()*sizeof(wchar_t));deny();}
    std::string out(static_cast<std::size_t>(count),'\0');
    if(count&&WideCharToMultiByte(CP_UTF8,WC_ERR_INVALID_CHARS,wide.data(),n,out.data(),count,nullptr,nullptr)!=count){
        SecureZeroMemory(wide.data(),wide.size()*sizeof(wchar_t));wipe(out);deny();}
    SecureZeroMemory(wide.data(),wide.size()*sizeof(wchar_t));return out;
}
struct Registry{HKEY key=nullptr;~Registry(){if(key)RegCloseKey(key);}};
struct PublicRecord{std::string raw,ca_pin,profile_pin;BoundProfile profile;};
PublicRecord verify_record(std::string raw,std::string ca,std::string pin){
    auto p=parse_registered_profile(raw,ca,pin,native_sha256);
    auto key=load_bound_device(p.device);
    if(native_sha256(key.key->public_spki())!=p.key_sha)deny();
    (void)native_ca_spki_pin(p.ca_der);
    return {std::move(raw),std::move(ca),std::move(pin),std::move(p)};
}
PublicRecord read_record(){
    DWORD size=0,type=0;
    if(RegGetValueW(HKEY_CURRENT_USER,RegistryPath,ProfileValue,RRF_RT_REG_BINARY|RRF_NOEXPAND,&type,nullptr,&size)!=ERROR_SUCCESS||
       type!=REG_BINARY||size==0||size>MaxRecord)deny();
    std::string data(size,'\0');
    if(RegGetValueW(HKEY_CURRENT_USER,RegistryPath,ProfileValue,RRF_RT_REG_BINARY|RRF_NOEXPAND,&type,data.data(),&size)!=ERROR_SUCCESS||
       size!=data.size())deny();
    auto record=parse_json(data).as<Object>();if(record.size()!=3)deny();
    return verify_record(record.at("public_record").as<std::string>(),record.at("ca_pin").as<std::string>(),record.at("profile_pin").as<std::string>());
}
void save_record(const PublicRecord& p){
    auto raw=encode_json(Json{Object{{"public_record",Json{p.raw}},{"ca_pin",Json{p.ca_pin}},{"profile_pin",Json{p.profile_pin}}}});
    if(raw.size()>MaxRecord)deny();
    Registry registry;
    if(RegCreateKeyExW(HKEY_CURRENT_USER,RegistryPath,0,nullptr,0,KEY_SET_VALUE,nullptr,&registry.key,nullptr)!=ERROR_SUCCESS||
       RegSetValueExW(registry.key,ProfileValue,0,REG_BINARY,reinterpret_cast<const BYTE*>(raw.data()),static_cast<DWORD>(raw.size()))!=ERROR_SUCCESS)deny();
}
void forget_record(){
    Registry registry;auto status=RegOpenKeyExW(HKEY_CURRENT_USER,RegistryPath,0,KEY_SET_VALUE,&registry.key);
    if(status==ERROR_FILE_NOT_FOUND)return;
    if(status!=ERROR_SUCCESS)deny();
    status=RegDeleteValueW(registry.key,ProfileValue);
    if(status!=ERROR_SUCCESS&&status!=ERROR_FILE_NOT_FOUND)deny();
}
struct Secrets{std::string password,otp;~Secrets(){wipe(password);wipe(otp);}};
struct Workspace{
    HINSTANCE instance{};HWND window{};std::array<HWND,Output-Import+1> controls{};
    std::unique_ptr<PublicRecord> profile;std::unique_ptr<BoundDeviceTransport> transport;std::unique_ptr<OwnerClient> owner;std::unique_ptr<OperationJournal> recovery;
    std::chrono::steady_clock::time_point expiry{};
    std::thread worker;bool busy=false,closing=false;int exit_code=0;
    HWND get(Id id){return controls.at(id-Import);}
    HWND add(Id id,const wchar_t* kind,const wchar_t* title,DWORD style,int x,int y,int w,int h){
        auto c=CreateWindowExW(0,kind,title,WS_CHILD|WS_VISIBLE|style,x,y,w,h,window,reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),instance,nullptr);
        if(!c)deny();
        controls.at(id-Import)=c;SendMessageW(c,WM_SETFONT,reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)),TRUE);return c;
    }
    void label(const wchar_t* title,int y){
        auto c=CreateWindowExW(0,L"STATIC",title,WS_CHILD|WS_VISIBLE,12,y,180,26,window,nullptr,instance,nullptr);
        if(c)SendMessageW(c,WM_SETFONT,reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)),TRUE);
    }
    void show(std::wstring_view text){
        std::wstring lines;lines.reserve(text.size()+16);
        wchar_t prior=0;for(wchar_t c:text){if(c==L'\n'&&prior!=L'\r')lines.push_back(L'\r');lines.push_back(c);prior=c;}
        SetWindowTextW(get(Output),lines.c_str());
    }
    void set_profile_text(){
        auto message=profile?widen("Verified public device "+profile->profile.device+"\r\n"+profile->profile.origin):L"No verified registered public record.";
        SetWindowTextW(get(ProfileLabel),message.c_str());
    }
    void layout(){
        add(Import,L"BUTTON",L"Import approved public record",BS_PUSHBUTTON|WS_TABSTOP,12,12,225,30);
        add(Prepare,L"BUTTON",L"Prepare local device key",BS_PUSHBUTTON|WS_TABSTOP,245,12,200,30);
        add(Forget,L"BUTTON",L"Forget public profile",BS_PUSHBUTTON|WS_TABSTOP,453,12,170,30);
        add(Legacy,L"BUTTON",L"Legacy test workspace",BS_PUSHBUTTON|WS_TABSTOP,631,12,180,30);
        add(ProfileLabel,L"STATIC",L"",0,12,51,800,55);
        label(L"Owner test password",116);
        auto pw=add(Password,L"EDIT",L"",WS_BORDER|WS_TABSTOP|ES_AUTOHSCROLL|ES_PASSWORD,190,111,620,28);SendMessageW(pw,EM_SETLIMITTEXT,256,0);
        label(L"Fresh authenticator code",150);
        auto otp=add(Otp,L"EDIT",L"",WS_BORDER|WS_TABSTOP|ES_AUTOHSCROLL|ES_PASSWORD|ES_NUMBER,190,145,180,28);SendMessageW(otp,EM_SETLIMITTEXT,6,0);
        add(Login,L"BUTTON",L"Sign in with fresh MFA",BS_PUSHBUTTON|WS_TABSTOP,12,187,220,30);
        add(Refresh,L"BUTTON",L"Refresh test bench status",BS_PUSHBUTTON|WS_TABSTOP,240,187,220,30);
        add(SignOut,L"BUTTON",L"Sign out",BS_PUSHBUTTON|WS_TABSTOP,468,187,140,30);
        add(Diagnostics,L"BUTTON",L"Read host resources",BS_PUSHBUTTON|WS_TABSTOP,616,187,194,30);
        add(ReviewCheck,L"BUTTON",L"Review earlier TEST check",BS_PUSHBUTTON|WS_TABSTOP,12,225,245,32);
        add(QueueCheck,L"BUTTON",L"Queue / reconcile exact check",BS_PUSHBUTTON|WS_TABSTOP,265,225,250,32);
        add(Reports,L"BUTTON",L"Read recent TEST outcomes",BS_PUSHBUTTON|WS_TABSTOP,523,225,287,32);
        add(StoreInventory,L"BUTTON",L"Read TEST database inventory",BS_PUSHBUTTON|WS_TABSTOP,12,263,287,32);
        auto output=add(Output,L"EDIT",L"Registered TEST status. Optional earlier check requires host enablement and fresh MFA. No CI dispatch, activation, management or install.",
                        WS_BORDER|ES_MULTILINE|ES_READONLY|ES_AUTOVSCROLL|WS_VSCROLL|WS_TABSTOP,12,308,800,290);
        SendMessageW(output,EM_SETLIMITTEXT,200000,0);
        if(has_registered_public_profile())try{profile=std::make_unique<PublicRecord>(read_record());}
        catch(...){show(L"Saved public record or local key invalid. Import a verified record or forget it. No connection attempted.");}
        set_profile_text();buttons();
    }
    void buttons(){
        bool connected=owner!=nullptr;
        for(auto id:{Import,Prepare,Forget,Legacy})EnableWindow(get(id),!busy&&!connected);
        for(auto id:{Password,Otp,Login}){EnableWindow(get(id),!busy&&!connected&&profile!=nullptr);ShowWindow(get(id),connected?SW_HIDE:SW_SHOW);}
        for(auto id:{Refresh,Diagnostics,SignOut,ReviewCheck,QueueCheck,Reports,StoreInventory}){EnableWindow(get(id),!busy&&connected);ShowWindow(get(id),connected?SW_SHOW:SW_HIDE);}
        bool check=!busy&&connected&&owner->fresh_registered_check()&&owner->recovery_available()
            &&(!owner->has_pending()||owner->bench_check_pending());
        EnableWindow(get(ReviewCheck),check&&!owner->pending_blocks_new());
        EnableWindow(get(QueueCheck),check&&owner->bench_check_pending()&&owner->can_execute());
    }
    void start(std::function<std::wstring()> task){
        if(busy)return;
        busy=true;buttons();show(L"Working with verified registered test provider…");
        worker=std::thread([this,task=std::move(task)]{
            std::wstring* result=nullptr;
            try{result=new std::wstring(task());}catch(...){result=new std::wstring(L"Connection denied, expired or unavailable.");}
            PostMessageW(window,Finished,0,reinterpret_cast<LPARAM>(result));
        });
    }
    void clear_session(){if(owner)owner->sign_out();owner.reset();recovery.reset();transport.reset();expiry={};}
    void signout(){start([this]{clear_session();return L"Local session cleared. Fresh owner MFA is required.";});}
    void finish(LPARAM arg){
        std::unique_ptr<std::wstring> result(reinterpret_cast<std::wstring*>(arg));if(worker.joinable())worker.join();busy=false;buttons();if(result)show(*result);
        if(closing){if(owner)signout();else DestroyWindow(window);}
    }
    void command(Id id){
        if(busy)return;
        if(id==Import&&!owner){
            auto raw=bench::choose_public_profile_file(window);if(raw.empty())return;
            auto row=parse_json(raw).as<Object>();auto ca=row.at("ca_sha256").as<std::string>(),pin=row.at("registered_profile_sha256").as<std::string>();
            if(!hash256(ca)||!hash256(pin))deny();
            MessageBoxW(window,L"Confirm the certificate SHA-256 against the independently approved host record.",L"Certificate pin",MB_OK|MB_ICONINFORMATION);
            auto expected_ca=bench::confirm_public_fingerprint(window,ca);if(expected_ca.empty())return;
            MessageBoxW(window,L"Now confirm the separate registered profile SHA-256 against the independently approved host record.",L"Registered profile pin",MB_OK|MB_ICONINFORMATION);
            auto expected_pin=bench::confirm_public_fingerprint(window,pin);if(expected_pin.empty())return;
            auto record=verify_record(std::move(raw),std::move(expected_ca),std::move(expected_pin));
            save_record(record);profile=std::make_unique<PublicRecord>(std::move(record));set_profile_text();buttons();
            show(L"Approved public trust retained. Enter fresh owner test password and authenticator code. No credentials saved.");return;
        }
        if(id==Prepare&&!owner){start([]{return widen(public_enrollment_records(prepare_bound_device()));});return;}
        if(id==Forget&&!owner){
            forget_record();profile.reset();set_profile_text();buttons();show(L"Public record forgotten. Local registered device key retained.");return;
        }
        if(id==Legacy&&!owner){exit_code=open_legacy_workspace;DestroyWindow(window);return;}
        if(id==Login&&!owner&&profile){
            auto secrets=std::make_shared<Secrets>();secrets->password=typed_secret(get(Password));secrets->otp=typed_secret(get(Otp));
            start([this,secrets]{
                auto p=profile->profile;
                auto key=load_bound_device(p.device).key;
                auto t=std::make_unique<BoundDeviceTransport>(p,key,native_sha256,native_ca_spki_pin(p.ca_der));
                auto token=t->registered_login(secrets->password,secrets->otp);
                auto user=std::make_unique<OwnerClient>(*t,Scope{p.org,p.event,p.device},std::move(token));wipe(token);
                try{user->enroll();user->open();if(!t->registered_mode()||t->bound_level0())deny();
                    try{recovery=registered_check_vault(Scope{p.org,p.event,p.device},
                        native_sha256(p.registered_sha+"|"+p.ca_sha+"|"+p.origin));}catch(...){recovery.reset();}
                    user->attach_recovery(recovery.get());
                    expiry=std::chrono::steady_clock::now()+std::chrono::seconds(300);
                    owner=std::move(user);transport=std::move(t);
                    return widen("Verified registered owner. Optional early check requires host enablement and fresh MFA. Sign out and back in when the check buttons expire. No CI dispatch or release activation.\n"+owner->pending_summary());
                }catch(...){user->sign_out();throw;}
            });return;
        }
        if(id==Refresh&&owner){start([this]{
            try{if(!owner->active()||std::chrono::steady_clock::now()>=expiry)deny();owner->status();return widen(owner->update_status()+"\n"+owner->pending_summary());}
            catch(...){clear_session();return std::wstring(L"Status unavailable or session expired. Sign in with fresh MFA.");}
        });return;}
        if(id==Diagnostics&&owner){start([this]{
            try{if(!owner->active()||std::chrono::steady_clock::now()>=expiry)deny();
                return widen(owner->registered_host_diagnostics()+"\n"+owner->pending_summary());}
            catch(...){if(!owner->active()||std::chrono::steady_clock::now()>=expiry){clear_session();return std::wstring(L"Session expired. Sign in with fresh owner MFA.");}
                return widen("Host resources unavailable or denied. Explicit TEST host enablement required. No change requested.\n"+owner->pending_summary());}
        });return;}
        if(id==Reports&&owner){start([this]{
            try{if(!owner->active()||std::chrono::steady_clock::now()>=expiry)deny();
                return widen(owner->registered_update_reports()+"\n"+owner->pending_summary());}
            catch(...){if(!owner->active()||std::chrono::steady_clock::now()>=expiry){clear_session();return std::wstring(L"Session expired. Sign in with fresh owner MFA.");}
                return widen("Recent TEST outcomes unavailable or denied. Explicit reports enablement required. No change requested.\n"+owner->pending_summary());}
        });return;}
        if(id==StoreInventory&&owner){start([this]{
            try{if(!owner->active()||std::chrono::steady_clock::now()>=expiry)deny();
                return widen(owner->registered_store_inventory()+"\n"+owner->pending_summary());}
            catch(...){if(!owner->active()||std::chrono::steady_clock::now()>=expiry){clear_session();return std::wstring(L"Session expired. Sign in with fresh owner MFA.");}
                return widen("Database inventory unavailable or denied. Explicit TEST inventory enablement required. No change requested.\n"+owner->pending_summary());}
        });return;}
        if(id==ReviewCheck&&owner&&owner->fresh_registered_check()&&!owner->pending_blocks_new()){
            if(owner->has_pending()&&!owner->bench_check_pending())deny();
            GUID g{};wchar_t value[40]{};
            if(FAILED(CoCreateGuid(&g))||StringFromGUID2(g,value,40)!=39)deny();
            std::string request;for(wchar_t c:std::wstring_view(value+1,36))request.push_back(static_cast<char>(c>=L'A'&&c<=L'F'?c+32:c));
            start([this,request]{
                try{if(!owner->fresh_registered_check())deny();owner->bench_check_review(request);
                    return widen("Review verified. Confirm exact earlier check.\n"+owner->pending_summary());}
                catch(...){return widen("Early check unavailable or denied. Host enablement and fresh MFA are required. No queue requested.\n"+owner->pending_summary());}
            });return;
        }
        if(id==QueueCheck&&owner&&owner->fresh_registered_check()&&owner->bench_check_pending()&&owner->can_execute()){
            auto request=owner->pending_operation();
            auto message=widen(owner->pending_summary()+"\n\nQueue or reconcile only this TEST request? No CI dispatch or activation.");
            if(MessageBoxW(window,message.c_str(),L"Confirm exact earlier TEST check",MB_YESNO|MB_ICONQUESTION|MB_DEFBUTTON2)!=IDYES)return;
            start([this,request]{
                try{if(!owner->fresh_registered_check()||owner->pending_operation()!=request)deny();
                    auto value=owner->bench_check_queue().as<Object>();
                    auto state=value.at("state").as<std::string>();
                    auto result=state=="completed"?"Host receipt: "+value.at("receipt").as<Object>().at("status").as<std::string>()+" (not activation)":
                        std::string("Queue outcome unknown; reconcile the same request only.");
                    return widen(result+"\n"+owner->pending_summary());}
                catch(...){return widen("Queue outcome unavailable or denied. Preserve pending request and use fresh MFA. Do not start another while uncertain.\n"+owner->pending_summary());}
            });return;
        }
        if(id==SignOut&&owner)signout();
    }
};
LRESULT CALLBACK proc(HWND hwnd,UINT msg,WPARAM wp,LPARAM lp){
    auto* w=reinterpret_cast<Workspace*>(GetWindowLongPtrW(hwnd,GWLP_USERDATA));
    try{
        if(msg==WM_NCCREATE){auto* c=reinterpret_cast<CREATESTRUCTW*>(lp);w=static_cast<Workspace*>(c->lpCreateParams);w->window=hwnd;SetWindowLongPtrW(hwnd,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(w));return TRUE;}
        if(!w)return DefWindowProcW(hwnd,msg,wp,lp);
        switch(msg){
        case WM_CREATE:w->layout();SetTimer(hwnd,1,1000,nullptr);return 0;
        case WM_COMMAND:if(HIWORD(wp)==BN_CLICKED)w->command(static_cast<Id>(LOWORD(wp)));return 0;
        case WM_TIMER:if(!w->busy&&w->owner){if(!w->owner->active()||std::chrono::steady_clock::now()>=w->expiry)w->signout();else w->buttons();}return 0;
        case Finished:w->finish(lp);return 0;
        case WM_CLOSE:w->closing=true;if(!w->busy){if(w->owner)w->signout();else DestroyWindow(hwnd);}return 0;
        case WM_DESTROY:KillTimer(hwnd,1);PostQuitMessage(w->exit_code);return 0;
        case WM_SIZE:if(w->get(Output)&&wp!=SIZE_MINIMIZED)MoveWindow(w->get(Output),12,270,std::max(250,static_cast<int>(LOWORD(lp))-24),std::max(80,static_cast<int>(HIWORD(lp))-282),TRUE);return 0;
        case WM_GETMINMAXINFO:reinterpret_cast<MINMAXINFO*>(lp)->ptMinTrackSize={850,480};return 0;
        }
    }catch(...){if(w&&w->get(Output))w->show(L"Registered status input, key or configuration denied.");if(msg==WM_CREATE)return -1;}
    return DefWindowProcW(hwnd,msg,wp,lp);
}
}
bool has_registered_public_profile()noexcept{
    DWORD size=0;auto status=RegGetValueW(HKEY_CURRENT_USER,RegistryPath,ProfileValue,RRF_RT_ANY,nullptr,nullptr,&size);
    return status==ERROR_SUCCESS;
}
int run_registered_workspace(HINSTANCE instance){
    Workspace workspace;workspace.instance=instance;
    WNDCLASSW wc{};wc.lpfnWndProc=proc;wc.hInstance=instance;wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);
    wc.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_WINDOW+1);wc.lpszClassName=L"LFCRegisteredOwnerStatus";
    if(!RegisterClassW(&wc)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)return 2;
    HWND hwnd=CreateWindowExW(0,wc.lpszClassName,identity::registered_title,WS_OVERLAPPEDWINDOW,
       CW_USEDEFAULT,CW_USEDEFAULT,850,680,nullptr,nullptr,instance,&workspace);
    if(!hwnd)return 2;
    ShowWindow(hwnd,SW_SHOW);UpdateWindow(hwnd);
    MSG msg{};while(GetMessageW(&msg,nullptr,0,0)>0){if(!IsDialogMessageW(hwnd,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}}
    if(workspace.worker.joinable())workspace.worker.join();
    return static_cast<int>(msg.wParam);
}
}
