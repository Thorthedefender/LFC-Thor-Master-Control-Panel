#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
#include <wincred.h>
#include <dpapi.h>
#include "operation_vault.hpp"
#include <stdexcept>
namespace lfc::owner {
namespace {
[[noreturn]] void fail(){throw std::runtime_error("Owner operation recovery unavailable");}
struct Blob {
    DATA_BLOB b{};
    ~Blob(){if(b.pbData){SecureZeroMemory(b.pbData,b.cbData);LocalFree(b.pbData);}}
};
struct Credential {
    PCREDENTIALW p=nullptr;
    ~Credential(){if(p){if(p->CredentialBlob)SecureZeroMemory(p->CredentialBlob,p->CredentialBlobSize);CredFree(p);}}
};
class Vault final:public OperationJournal {
    Scope scope_;std::string trust_;std::wstring key_,lock_;
    DATA_BLOB entropy(){return {static_cast<DWORD>(key_.size()*sizeof(wchar_t)),reinterpret_cast<BYTE*>(key_.data())};}
public:
    Vault(Scope scope,std::string trust,bool registered=false):scope_(std::move(scope)),trust_(std::move(trust)){
        if(!uuid(scope_.org)||!uuid(scope_.event)||!uuid(scope_.device)||trust_.empty())fail();
        auto key=std::string(registered?"LFC/Owner/RegisteredCheckJournal/v1/":"LFC/Owner/OperationJournal/v1/")+scope_.org+"/"+scope_.event+"/"+scope_.device;
        key_.assign(key.begin(),key.end());
        auto lock=std::string(registered?"Local\\LFC-Owner-RegisteredCheckJournal-":"Local\\LFC-Owner-OperationJournal-")+scope_.org+"-"+scope_.event+"-"+scope_.device;
        lock_.assign(lock.begin(),lock.end());
    }
    std::optional<Pending> read()override{
        Credential c;
        if(!CredReadW(key_.c_str(),CRED_TYPE_GENERIC,0,&c.p)){if(GetLastError()==ERROR_NOT_FOUND)return std::nullopt;fail();}
        if(!c.p->CredentialBlob||!c.p->CredentialBlobSize||c.p->CredentialBlobSize>CRED_MAX_CREDENTIAL_BLOB_SIZE)fail();
        DATA_BLOB cipher{c.p->CredentialBlobSize,c.p->CredentialBlob};auto e=entropy();Blob plain;
        if(!CryptUnprotectData(&cipher,nullptr,&e,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&plain.b))fail();
        return decode_record({reinterpret_cast<char*>(plain.b.pbData),plain.b.cbData},scope_,trust_);
    }
    void save(const Pending& p)override{
        struct Lock {HANDLE h;bool held=false;~Lock(){if(h){if(held)ReleaseMutex(h);CloseHandle(h);}}} lock{CreateMutexW(nullptr,FALSE,lock_.c_str())};
        if(!lock.h)fail();auto result=WaitForSingleObject(lock.h,0);
        if(result!=WAIT_OBJECT_0&&result!=WAIT_ABANDONED)fail();lock.held=true;
        auto old=read();
        if(old&&old->operation!=p.operation&&old->state!="completed"&&old->state!="failed")fail();
        auto raw=encode_record(p,scope_,trust_);
        DATA_BLOB plain{static_cast<DWORD>(raw.size()),reinterpret_cast<BYTE*>(raw.data())};auto e=entropy();Blob cipher;
        auto protected_ok=CryptProtectData(&plain,L"LFC owner recovery",&e,nullptr,nullptr,CRYPTPROTECT_UI_FORBIDDEN,&cipher.b);wipe(raw);
        if(!protected_ok||cipher.b.cbData>CRED_MAX_CREDENTIAL_BLOB_SIZE)fail();
        CREDENTIALW c{};c.Type=CRED_TYPE_GENERIC;c.TargetName=key_.data();c.Persist=CRED_PERSIST_LOCAL_MACHINE;
        c.CredentialBlob=cipher.b.pbData;c.CredentialBlobSize=cipher.b.cbData;
        if(!CredWriteW(&c,0))fail();
        auto verified=read();if(!verified||encode_record(*verified,scope_,trust_)!=encode_record(p,scope_,trust_))fail();
    }
};
}
std::unique_ptr<OperationJournal> owner_operation_vault(Scope scope,std::string trust){return std::make_unique<Vault>(std::move(scope),std::move(trust));}
std::unique_ptr<OperationJournal> registered_check_vault(Scope scope,std::string trust){
    if(!hash256(trust))fail();
    return std::make_unique<Vault>(std::move(scope),std::move(trust),true);
}
}
