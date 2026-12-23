#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <ncrypt.h>
#include <bcrypt.h>
#include <wincred.h>
#include <iphlpapi.h>
#include <objbase.h>
#include "bound_device_key.hpp"
#include "../bench/bench_profile_cng.hpp"
#include <array>
#include <cstring>
#include <regex>
#include <set>
#include <stdexcept>
#include <vector>
namespace lfc::owner {
namespace {
[[noreturn]] void deny(){throw std::runtime_error("Registered owner Windows key unavailable");}
constexpr wchar_t target[]=L"LFC/OwnerBoundSynthetic/device-id";
bool uuid(std::string_view s){static const std::regex r("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}");return std::regex_match(s.begin(),s.end(),r);}
std::wstring widen(std::string_view s){return std::wstring(s.begin(),s.end());}
struct Cred{PCREDENTIALW p=nullptr;~Cred(){if(p)CredFree(p);}};
std::string saved_id(){
    Cred c;if(!CredReadW(target,CRED_TYPE_GENERIC,0,&c.p)){if(GetLastError()==ERROR_NOT_FOUND)return {};deny();}
    std::string value(reinterpret_cast<const char*>(c.p->CredentialBlob),c.p->CredentialBlobSize);
    if(!uuid(value))deny();return value;
}
std::string make_id(){
    GUID g{};wchar_t text[40]{};
    if(FAILED(CoCreateGuid(&g))||StringFromGUID2(g,text,40)!=39)deny();
    std::string id;for(int i=1;i<37;i++){wchar_t c=text[i];if(c>=L'A'&&c<=L'F')c+=L'a'-L'A';id+=static_cast<char>(c);}
    if(!uuid(id))deny();return id;
}
void save_id(std::string& id){CREDENTIALW c{};c.Type=CRED_TYPE_GENERIC;c.TargetName=const_cast<LPWSTR>(target);c.CredentialBlobSize=static_cast<DWORD>(id.size());
    c.CredentialBlob=reinterpret_cast<LPBYTE>(id.data());c.Persist=CRED_PERSIST_LOCAL_MACHINE;
    if(!CredWriteW(&c,0))deny();}
struct NcryptHandle{NCRYPT_HANDLE h{};~NcryptHandle(){if(h)NCryptFreeObject(h);}NcryptHandle()=default;NcryptHandle(const NcryptHandle&)=delete;NcryptHandle& operator=(const NcryptHandle&)=delete;};
class CngDeviceKey final: public DeviceKey {
    NcryptHandle provider_,key_;
public:
    explicit CngDeviceKey(std::string_view id,bool create){
        if(!uuid(id)||NCryptOpenStorageProvider(&provider_.h,MS_KEY_STORAGE_PROVIDER,0)!=ERROR_SUCCESS)deny();
        const auto alias=L"LFC-Owner-ECDSA-Synthetic-"+widen(id);
        if(create){
            if(NCryptCreatePersistedKey(provider_.h,&key_.h,NCRYPT_ECDSA_P256_ALGORITHM,alias.c_str(),0,0)!=ERROR_SUCCESS)deny();
            DWORD export_policy=0;
            if(NCryptSetProperty(key_.h,NCRYPT_EXPORT_POLICY_PROPERTY,reinterpret_cast<PBYTE>(&export_policy),sizeof(export_policy),NCRYPT_PERSIST_FLAG)!=ERROR_SUCCESS||
               NCryptFinalizeKey(key_.h,0)!=ERROR_SUCCESS)deny();
        }else if(NCryptOpenKey(provider_.h,&key_.h,alias.c_str(),0,0)!=ERROR_SUCCESS)deny();
        DWORD policy=~0u,n=0;
        if(NCryptGetProperty(key_.h,NCRYPT_EXPORT_POLICY_PROPERTY,reinterpret_cast<PBYTE>(&policy),sizeof(policy),&n,0)!=ERROR_SUCCESS||
           n!=sizeof(policy)||policy!=0)deny();
        (void)public_spki();
    }
    std::string public_spki()const override{
        DWORD n=0;std::array<unsigned char,sizeof(BCRYPT_ECCKEY_BLOB)+64> raw{};
        if(NCryptExportKey(key_.h,0,BCRYPT_ECCPUBLIC_BLOB,nullptr,raw.data(),static_cast<DWORD>(raw.size()),&n,0)!=ERROR_SUCCESS||
           n!=raw.size())deny();
        BCRYPT_ECCKEY_BLOB header{};std::memcpy(&header,raw.data(),sizeof(header));
        if(header.dwMagic!=BCRYPT_ECDSA_PUBLIC_P256_MAGIC||header.cbKey!=32)deny();
        constexpr unsigned char prefix[]={0x30,0x59,0x30,0x13,0x06,0x07,0x2a,0x86,0x48,0xce,0x3d,0x02,0x01,
          0x06,0x08,0x2a,0x86,0x48,0xce,0x3d,0x03,0x01,0x07,0x03,0x42,0x00,0x04};
        std::string encoded(reinterpret_cast<const char*>(prefix),sizeof(prefix));
        encoded.append(reinterpret_cast<const char*>(raw.data()+sizeof(header)),64);return encoded;
    }
    std::string sign(std::string_view exact)const override{
        auto digest=native_sha256(exact);std::array<unsigned char,32> hashed{};
        auto hex=[](char c)->unsigned{return c<='9'?static_cast<unsigned>(c-'0'):static_cast<unsigned>(c-'a'+10);};
        if(digest.size()!=64)deny();
        for(std::size_t i=0;i<hashed.size();++i)hashed[i]=static_cast<unsigned char>((hex(digest[2*i])<<4)|hex(digest[2*i+1]));
        std::array<unsigned char,64> signature{};DWORD n=0;
        if(NCryptSignHash(key_.h,nullptr,hashed.data(),static_cast<DWORD>(hashed.size()),signature.data(),static_cast<DWORD>(signature.size()),&n,0)!=ERROR_SUCCESS||n!=signature.size())deny();
        auto integer=[](const unsigned char* raw){std::size_t start=0;while(start<31&&raw[start]==0)++start;
            std::string result;result+=static_cast<char>(0x02);bool pad=(raw[start]&0x80)!=0;result+=static_cast<char>(32-start+(pad?1:0));
            if(pad){result+='\0';}result.append(reinterpret_cast<const char*>(raw+start),32-start);return result;};
        auto body=integer(signature.data())+integer(signature.data()+32);std::string der;der+=static_cast<char>(0x30);der+=static_cast<char>(body.size());der+=body;return der;
    }
};
std::set<std::string> local_peers(){
    ULONG bytes=0;ULONG flags=GAA_FLAG_SKIP_ANYCAST|GAA_FLAG_SKIP_MULTICAST|GAA_FLAG_SKIP_DNS_SERVER;
    if(GetAdaptersAddresses(AF_INET6,flags,nullptr,nullptr,&bytes)!=ERROR_BUFFER_OVERFLOW||bytes>1024*1024)return {};
    std::vector<unsigned char> raw(bytes);auto* first=reinterpret_cast<IP_ADAPTER_ADDRESSES*>(raw.data());
    if(GetAdaptersAddresses(AF_INET6,flags,nullptr,first,&bytes)!=NO_ERROR)return {};
    std::set<std::string> result;
    for(auto* a=first;a;a=a->Next)if(a->OperStatus==IfOperStatusUp)for(auto* u=a->FirstUnicastAddress;u;u=u->Next){
        if(!u->Address.lpSockaddr||u->Address.lpSockaddr->sa_family!=AF_INET6)continue;
        auto* ip=reinterpret_cast<SOCKADDR_IN6*>(u->Address.lpSockaddr);
        if((ip->sin6_addr.u.Byte[0]&0xfe)!=0xfc)continue;
        char text[INET6_ADDRSTRLEN]{};if(InetNtopA(AF_INET6,&ip->sin6_addr,text,sizeof(text)))result.insert(text);
    }
    return result;
}
}
std::string native_sha256(std::string_view raw){lfc::bench::CngProfile crypto;return crypto.sha256({reinterpret_cast<const unsigned char*>(raw.data()),raw.size()});}
std::string native_ca_spki_pin(std::string_view raw){lfc::bench::CngProfile crypto;return crypto.spki_pin({reinterpret_cast<const unsigned char*>(raw.data()),raw.size()});}
LocalBoundDevice prepare_bound_device(){
    auto id=saved_id();if(!id.empty())return {id,std::make_shared<CngDeviceKey>(id,false)};
    id=make_id();auto key=std::make_shared<CngDeviceKey>(id,true);save_id(id);return {id,std::move(key)};
}
LocalBoundDevice load_bound_device(std::string_view approved_id){
    auto id=saved_id();if(id!=approved_id)deny();return {id,std::make_shared<CngDeviceKey>(id,false)};
}
std::string public_enrollment_records(const LocalBoundDevice& device){
    auto spki=encode64(device.key->public_spki());auto peers=local_peers();
    std::string out="Public Windows device ID: "+device.id+"\r\nPublic SPKI SHA-256: "+native_sha256(device.key->public_spki())+"\r\n";
    if(peers.empty()){out+="No local ULA detected. Configure/approve an actual IPv6 network separately; no fallback.\r\n";peers.insert("REPLACE_WITH_ACTUAL_ULA");}
    for(const auto& ip:peers){out+="{\"client\":\"windows\",\"device_id\":\""+device.id+"\",\"ipv6\":\""+ip+"\",\"spki_b64\":\""+spki+"\"}\r\n";}
    return out+"Approve the actual device/ULA record locally on the Pi; the private key never leaves this Windows user account.";
}
}
