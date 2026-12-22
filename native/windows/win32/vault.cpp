#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincred.h>
#include "vault.hpp"
#include <memory>
#include <stdexcept>
namespace lfc::owner {
namespace {
std::wstring label(const Scope& s){
    if(!uuid(s.org)||!uuid(s.event)||!uuid(s.device))throw std::invalid_argument("Invalid fixture scope");
    auto key="LFC/Owner/Test/"+s.org+"/"+s.event+"/"+s.device;
    return std::wstring(key.begin(),key.end());
}
struct Free{void operator()(CREDENTIALW* p)const noexcept{if(p){if(p->CredentialBlob)SecureZeroMemory(p->CredentialBlob,p->CredentialBlobSize);CredFree(p);}}};
}
void save_test_proof(const Scope& scope,std::string_view proof){
    if(!valid_proof(proof))throw std::invalid_argument("Invalid proof");
    auto key=label(scope);CREDENTIALW value{};value.Type=CRED_TYPE_GENERIC;value.TargetName=key.data();
    value.CredentialBlob=reinterpret_cast<LPBYTE>(const_cast<char*>(proof.data()));value.CredentialBlobSize=static_cast<DWORD>(proof.size());
    value.Persist=CRED_PERSIST_LOCAL_MACHINE;
    if(!CredWriteW(&value,0))throw std::runtime_error("Owner test proof save failed");
}
std::string load_test_proof(const Scope& scope){
    auto key=label(scope);PCREDENTIALW raw=nullptr;
    if(!CredReadW(key.c_str(),CRED_TYPE_GENERIC,0,&raw))throw std::runtime_error("No saved owner test proof");
    std::unique_ptr<CREDENTIALW,Free> entry(raw);
    if(!entry->CredentialBlob||!entry->CredentialBlobSize||entry->CredentialBlobSize>4096)throw std::runtime_error("Invalid test credential");
    std::string result(reinterpret_cast<char*>(entry->CredentialBlob),entry->CredentialBlobSize);
    if(!valid_proof(result)){wipe(result);throw std::runtime_error("Invalid test credential");}return result;
}
void forget_test_proof(const Scope& scope){
    auto key=label(scope);
    if(!CredDeleteW(key.c_str(),CRED_TYPE_GENERIC,0)&&GetLastError()!=ERROR_NOT_FOUND)throw std::runtime_error("Credential removal failed");
}
}
