#include "bench_import.hpp"
#include "bench_profile_cng.hpp"
#include <commdlg.h>
#include <chrono>
#include <array>
#include <stdexcept>
#include <string>
namespace lfc::bench {
namespace {
struct FileHandle{HANDLE handle=INVALID_HANDLE_VALUE;~FileHandle(){if(handle!=INVALID_HANDLE_VALUE)CloseHandle(handle);}};
std::wstring widen(std::string_view s){return std::wstring(s.begin(),s.end());}
std::string selected_file(HWND parent){
    std::array<wchar_t,32768> path{};
    OPENFILENAMEW dialog{};dialog.lStructSize=sizeof(dialog);dialog.hwndOwner=parent;
    dialog.lpstrFilter=L"LFC signed public test profile (*.json)\0*.json\0\0";
    dialog.lpstrFile=path.data();dialog.nMaxFile=static_cast<DWORD>(path.size());
    dialog.lpstrTitle=L"Select public LFC synthetic test profile";
    dialog.Flags=OFN_FILEMUSTEXIST|OFN_PATHMUSTEXIST|OFN_NOCHANGEDIR|OFN_DONTADDTORECENT|OFN_HIDEREADONLY;
    if(!GetOpenFileNameW(&dialog))return {};
    std::wstring name(path.data());
    if(name.size()<4||name[1]!=L':'||name[2]!=L'\\'||name.find(L':',2)!=std::wstring::npos)
        throw std::runtime_error("Local disk profile required");
    wchar_t root[]={name[0],L':',L'\\',0};
    auto kind=GetDriveTypeW(root);
    if(kind!=DRIVE_FIXED&&kind!=DRIVE_REMOVABLE)throw std::runtime_error("Local disk profile required");
    FileHandle file{CreateFileW(name.c_str(),GENERIC_READ,FILE_SHARE_READ,nullptr,OPEN_EXISTING,FILE_FLAG_OPEN_REPARSE_POINT,nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    if(file.handle==INVALID_HANDLE_VALUE||GetFileType(file.handle)!=FILE_TYPE_DISK||!GetFileInformationByHandle(file.handle,&info)||
       (info.dwFileAttributes&(FILE_ATTRIBUTE_DIRECTORY|FILE_ATTRIBUTE_REPARSE_POINT))||info.nFileSizeHigh||info.nFileSizeLow<1||info.nFileSizeLow>16384)
       throw std::runtime_error("Invalid bounded profile file");
    std::string data(info.nFileSizeLow,'\0');DWORD n=0;
    if(!ReadFile(file.handle,data.data(),info.nFileSizeLow,&n,nullptr)||n!=info.nFileSizeLow)
        throw std::runtime_error("Profile read failed");
    return data;
}
struct FingerprintDialog{
    std::wstring preview;std::string entered;HWND edit{};bool done=false;
};
constexpr wchar_t WindowClass[]=L"LFC.PrivateBench.Fingerprint.v1";
LRESULT CALLBACK proc(HWND w,UINT msg,WPARAM wp,LPARAM lp){
    auto* state=reinterpret_cast<FingerprintDialog*>(GetWindowLongPtrW(w,GWLP_USERDATA));
    if(msg==WM_NCCREATE){
        state=static_cast<FingerprintDialog*>(reinterpret_cast<CREATESTRUCTW*>(lp)->lpCreateParams);
        SetWindowLongPtrW(w,GWLP_USERDATA,reinterpret_cast<LONG_PTR>(state));return TRUE;
    }
    if(!state)return DefWindowProcW(w,msg,wp,lp);
    if(msg==WM_CREATE){
        const auto h=GetModuleHandleW(nullptr);
        auto add=[&](const wchar_t* kind,const wchar_t* title,DWORD style,int x,int y,int width,int height,int id){
            auto c=CreateWindowExW(0,kind,title,WS_VISIBLE|WS_CHILD|style,x,y,width,height,w,
                reinterpret_cast<HMENU>(static_cast<INT_PTR>(id)),h,nullptr);
            if(c)SendMessageW(c,WM_SETFONT,reinterpret_cast<WPARAM>(GetStockObject(DEFAULT_GUI_FONT)),TRUE);
            return c;
        };
        add(L"STATIC",L"Compare this untrusted file fingerprint with the Pi terminal:",0,12,12,620,24,0);
        add(L"EDIT",state->preview.c_str(),WS_BORDER|ES_READONLY,12,40,620,26,0);
        add(L"STATIC",L"Type the full SHA-256 from the Pi terminal, not from the file:",0,12,76,620,24,0);
        state->edit=add(L"EDIT",L"",WS_BORDER|WS_TABSTOP|ES_AUTOHSCROLL,12,102,620,28,101);
        if(!state->edit)return -1;
        SendMessageW(state->edit,EM_SETLIMITTEXT,64,0);
        add(L"BUTTON",L"Verify and connect",WS_TABSTOP|BS_DEFPUSHBUTTON,12,145,170,29,IDOK);
        add(L"BUTTON",L"Cancel",WS_TABSTOP,194,145,110,29,IDCANCEL);
        SetFocus(state->edit);return 0;
    }
    if(msg==WM_COMMAND){
        auto id=LOWORD(wp);
        if(id==IDOK){
            wchar_t buf[65]{};
            if(GetWindowTextW(state->edit,buf,65)!=64){
                MessageBoxW(w,L"Enter exactly 64 lowercase hexadecimal characters.",L"Independent fingerprint required",MB_OK|MB_ICONWARNING);return 0;}
            std::string value;for(int i=0;i<64;++i){auto c=buf[i];if(!((c>=L'0'&&c<=L'9')||(c>=L'a'&&c<=L'f'))){
                MessageBoxW(w,L"Enter the exact lowercase SHA-256.",L"Invalid fingerprint",MB_OK|MB_ICONWARNING);return 0;}value.push_back(static_cast<char>(c));}
            if(widen(value)!=state->preview){MessageBoxW(w,L"Fingerprint mismatch. The profile is not trusted.",L"Denied",MB_OK|MB_ICONERROR);return 0;}
            state->entered=std::move(value);DestroyWindow(w);return 0;
        }
        if(id==IDCANCEL){DestroyWindow(w);return 0;}
    }
    if(msg==WM_CLOSE){DestroyWindow(w);return 0;}
    if(msg==WM_DESTROY){state->done=true;return 0;}
    return DefWindowProcW(w,msg,wp,lp);
}
std::string confirm(HWND parent,std::string_view preview){
    const auto instance=GetModuleHandleW(nullptr);
    WNDCLASSW wc{};wc.lpfnWndProc=proc;wc.hInstance=instance;wc.lpszClassName=WindowClass;
    wc.hCursor=LoadCursorW(nullptr,IDC_ARROW);wc.hbrBackground=reinterpret_cast<HBRUSH>(COLOR_BTNFACE+1);
    if(!RegisterClassW(&wc)&&GetLastError()!=ERROR_CLASS_ALREADY_EXISTS)throw std::runtime_error("Fingerprint dialog unavailable");
    FingerprintDialog state{widen(preview),{},nullptr,false};
    HWND window=CreateWindowExW(WS_EX_DLGMODALFRAME,WindowClass,L"Verify independent test bench fingerprint",
        WS_CAPTION|WS_SYSMENU,CW_USEDEFAULT,CW_USEDEFAULT,666,224,parent,nullptr,instance,&state);
    if(!window)throw std::runtime_error("Fingerprint dialog unavailable");
    if(parent)EnableWindow(parent,FALSE);
    ShowWindow(window,SW_SHOW);SetForegroundWindow(window);SetFocus(state.edit);
    MSG msg{};int status=1;
    while(!state.done&&(status=GetMessageW(&msg,nullptr,0,0))>0){
        if(!IsDialogMessageW(window,&msg)){TranslateMessage(&msg);DispatchMessageW(&msg);}
    }
    if(IsWindow(window))DestroyWindow(window);
    if(parent){EnableWindow(parent,TRUE);SetActiveWindow(parent);}
    if(status==0)PostQuitMessage(static_cast<int>(msg.wParam));
    return state.entered;
}
}
std::int64_t wall_seconds() noexcept{return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();}
std::int64_t monotonic_millis() noexcept{return static_cast<std::int64_t>(GetTickCount64());}
std::string choose_public_profile_file(HWND parent){return selected_file(parent);}
std::string confirm_public_fingerprint(HWND parent,std::string_view fingerprint){return confirm(parent,fingerprint);}
std::shared_ptr<BenchTls> import_profile(HWND parent,std::string_view audience){
    auto raw=selected_file(parent);if(raw.empty())return {};
    CngProfile crypto;auto preview=preview_fingerprint(raw,crypto);
    if(preview.size()!=64)throw std::runtime_error("Invalid profile certificate");
    auto expected=confirm(parent,preview);if(expected.empty())return {};
    return std::make_shared<BenchTls>(raw,audience,expected,crypto,wall_seconds(),monotonic_millis());
}
}
