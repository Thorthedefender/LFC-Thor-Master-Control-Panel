#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include "secure_transport.hpp"
#include <winhttp.h>
#include <stdexcept>
#include <memory>

namespace lfc::owner {
namespace {
struct Close {void operator()(void* h) const noexcept {if(h)WinHttpCloseHandle(h);}};
using Handle=std::unique_ptr<void,Close>;
std::wstring widen(std::string_view s){return std::wstring(s.begin(),s.end());}
}
WinHttpTransport::WinHttpTransport(std::string origin){
    if(!local_origin(origin))throw std::invalid_argument("Test TLS origin required");
    host_=L"127.0.0.1";port_=static_cast<unsigned short>(std::stoi(origin.substr(origin.rfind(':')+1)));
}
std::string WinHttpTransport::post(std::string_view path,std::string_view body,std::string_view proof){
    if(!owner_path(path)||!valid_proof(proof)||body.size()>8192)throw std::invalid_argument("Invalid request");
    Handle session(WinHttpOpen(L"LFC-Owner-Windows/0.1",WINHTTP_ACCESS_TYPE_NO_PROXY,WINHTTP_NO_PROXY_NAME,WINHTTP_NO_PROXY_BYPASS,0));
    if(!session||!WinHttpSetTimeouts(session.get(),3000,3000,3000,5000))throw std::runtime_error("TLS unavailable");
    Handle connection(WinHttpConnect(session.get(),host_.c_str(),port_,0));if(!connection)throw std::runtime_error("TLS unavailable");
    std::wstring route=widen(path);
    Handle request(WinHttpOpenRequest(connection.get(),L"POST",route.c_str(),nullptr,WINHTTP_NO_REFERER,WINHTTP_DEFAULT_ACCEPT_TYPES,WINHTTP_FLAG_SECURE));
    if(!request)throw std::runtime_error("TLS unavailable");
    DWORD noRedirect=WINHTTP_OPTION_REDIRECT_POLICY_NEVER;
    if(!WinHttpSetOption(request.get(),WINHTTP_OPTION_REDIRECT_POLICY,&noRedirect,sizeof(noRedirect)))throw std::runtime_error("TLS policy unavailable");
    // Default OS certificate/hostname verification. Never set security-ignore flags.
    std::wstring headers=L"Content-Type: application/json\r\nAccept: application/json\r\nAuthorization: Bearer "+widen(proof)+L"\r\n";
    BOOL sent=WinHttpSendRequest(request.get(),headers.c_str(),static_cast<DWORD>(headers.size()),const_cast<char*>(body.data()),
        static_cast<DWORD>(body.size()),static_cast<DWORD>(body.size()),0);
    if(!headers.empty())SecureZeroMemory(headers.data(),headers.size()*sizeof(wchar_t));
    if(!sent||!WinHttpReceiveResponse(request.get(),nullptr))throw std::runtime_error("Owner TLS unavailable");
    DWORD status=0,size=sizeof(status);
    if(!WinHttpQueryHeaders(request.get(),WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,WINHTTP_HEADER_NAME_BY_INDEX,&status,&size,WINHTTP_NO_HEADER_INDEX)||status!=200)
        throw std::runtime_error("Owner request denied or unavailable");
    wchar_t type[128]{};size=sizeof(type);
    if(!WinHttpQueryHeaders(request.get(),WINHTTP_QUERY_CONTENT_TYPE,WINHTTP_HEADER_NAME_BY_INDEX,type,&size,WINHTTP_NO_HEADER_INDEX)||std::wstring_view(type)!=L"application/json")
        throw std::runtime_error("Unexpected media type");
    std::string result;char chunk[4096];
    for(;;){DWORD read=0;if(!WinHttpReadData(request.get(),chunk,static_cast<DWORD>(sizeof(chunk)),&read))throw std::runtime_error("Owner response unavailable");
        if(!read)break;if(read>262144-result.size())throw std::runtime_error("Owner response too large");result.append(chunk,read);}
    return result;
}
}
