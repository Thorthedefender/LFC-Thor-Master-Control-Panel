#include "bound_transport.hpp"
#include "../api/json.hpp"
#include <curl/curl.h>
#include <algorithm>
#include <array>
#include <ctime>
#include <memory>
#include <regex>
#include <stdexcept>
#ifdef _WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#else
#include <arpa/inet.h>
#endif
namespace lfc::owner {
namespace {
[[noreturn]] void deny(){throw std::runtime_error("Registered owner device request denied or unavailable");}
constexpr char alphabet[]="ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
bool hex64(std::string_view s){return s.size()==64&&std::all_of(s.begin(),s.end(),[](char c){return (c>='0'&&c<='9')||(c>='a'&&c<='f');});}
bool uuid(std::string_view s){static const std::regex r("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}");return std::regex_match(s.begin(),s.end(),r);}
bool ula(std::string_view s){
    if(s.empty()||s.size()>39||s.find(':')==std::string_view::npos||
       s.find_first_not_of("0123456789abcdef:")!=std::string_view::npos)return false;
    std::array<unsigned char,16> address{};std::string host(s);
#ifdef _WIN32
    auto rc=InetPtonA(AF_INET6,host.c_str(),address.data());
#else
    auto rc=inet_pton(AF_INET6,host.c_str(),address.data());
#endif
    return rc==1&&(address[0]&0xfe)==0xfc;
}
bool origin(std::string_view raw,bool loopback){
    static const std::regex r(R"(https://\[([a-f0-9:]+)\]:([1-9][0-9]{0,4}))");
    std::match_results<std::string_view::const_iterator> m;
    return std::regex_match(raw.begin(),raw.end(),m,r)&&(ula(m[1].str())||(loopback&&m[1].str()=="::1"))
        &&std::stoi(m[2].str())<=65535;
}
bool proof_ok(std::string_view s){return s.size()==43&&s.find_first_not_of("abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789-_")==std::string_view::npos;}
std::size_t append(char* p,std::size_t size,std::size_t n,void* user){
    auto& out=*static_cast<std::string*>(user);
    if(size&&n>262144/size)return 0;
    auto bytes=size*n;if(bytes>262144-out.size())return 0;
    try{out.append(p,bytes);return bytes;}catch(...){return 0;}
}
struct Headers{curl_slist* data=nullptr;~Headers(){curl_slist_free_all(data);}
    void add(const std::string& h){auto* p=curl_slist_append(data,h.c_str());if(!p)deny();data=p;}
};
struct Global{Global(){if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)deny();}~Global(){curl_global_cleanup();}};
}
std::string encode64(std::string_view raw){
    std::string result;for(std::size_t i=0;i<raw.size();i+=3){unsigned a=static_cast<unsigned char>(raw[i]),b=i+1<raw.size()?static_cast<unsigned char>(raw[i+1]):0,c=i+2<raw.size()?static_cast<unsigned char>(raw[i+2]):0;
        result+=alphabet[a>>2];result+=alphabet[((a&3)<<4)|(b>>4)];result+=i+1<raw.size()?alphabet[((b&15)<<2)|(c>>6)]:'=';result+=i+2<raw.size()?alphabet[c&63]:'=';}return result;
}
std::string decode64(std::string_view input,std::size_t limit){
    if(input.empty()||input.size()>4*((limit+2)/3)||input.size()%4)deny();
    auto digit=[](char c)->unsigned{auto p=std::string_view(alphabet,64).find(c);if(p==std::string_view::npos)deny();return static_cast<unsigned>(p);};
    std::string raw;
    for(std::size_t i=0;i<input.size();i+=4){auto a=digit(input[i]),b=digit(input[i+1]);raw+=static_cast<char>((a<<2)|(b>>4));
        auto c=input[i+2],d=input[i+3];if(c=='='){if(d!='='||i+4!=input.size())deny();break;}
        auto x=digit(c);raw+=static_cast<char>((b<<4)|(x>>2));if(d=='='){if(i+4!=input.size())deny();break;}
        raw+=static_cast<char>((x<<6)|digit(d));}
    if(raw.empty()||raw.size()>limit||encode64(raw)!=input)deny();
    return raw;
}
bool BoundProfile::active()const noexcept{if(registered())return true;auto now=std::time(nullptr);return now>=issued&&now<expires&&std::chrono::steady_clock::now()<deadline;}
BoundProfile parse_bound_profile(std::string_view raw,std::string_view independent,const lfc::owner_device::Sha256& hash,bool loopback){
    if(raw.empty()||raw.size()>32768||!hex64(independent)||!hash)deny();
    auto data=parse_json(raw).as<Object>();
    auto text=[&](const char* field){return data.at(field).as<std::string>();};
    if(data.size()!=12||data.at("schema_version").as<std::int64_t>()!=1||text("profile")!="synthetic-owner-device")deny();
    BoundProfile p{};p.origin=text("origin");p.org=text("org");p.event=text("event");p.device=text("device");p.peer=text("approved_ipv6");
    p.ca_der=decode64(text("ca_b64"),16384);p.ca_sha=text("ca_sha256");p.key_sha=text("spki_sha256");
    p.issued=data.at("issued_at_epoch").as<std::int64_t>();p.expires=data.at("expires_at_epoch").as<std::int64_t>();
    auto now=std::time(nullptr);if(!origin(p.origin,loopback)||!uuid(p.org)||!uuid(p.event)||!uuid(p.device)||!ula(p.peer)||
        !hex64(p.ca_sha)||p.ca_sha!=independent||hash(p.ca_der)!=p.ca_sha||!hex64(p.key_sha)||p.issued<=0||
        now<p.issued||now>=p.expires||p.expires-p.issued>900)deny();
    p.deadline=std::chrono::steady_clock::now()+std::chrono::seconds(p.expires-now);
    return p;
}
BoundProfile parse_registered_profile(std::string_view raw,std::string_view independent_ca,std::string_view independent_profile,const lfc::owner_device::Sha256& hash){
    if(raw.empty()||raw.size()>32768||!hex64(independent_ca)||!hex64(independent_profile)||!hash)deny();
    auto data=parse_json(raw).as<Object>();
    auto text=[&](const char* field){return data.at(field).as<std::string>();};
    if(data.size()!=12||data.at("schema_version").as<std::int64_t>()!=1||
       text("profile")!="registered-owner-test-device"||text("client")!="windows")deny();
    BoundProfile p{};p.origin=text("origin");p.org=text("org");p.event=text("event");p.device=text("device");p.peer=text("approved_ipv6");
    p.ca_der=decode64(text("ca_b64"),16384);p.ca_sha=text("ca_sha256");p.key_sha=text("spki_sha256");p.registered_sha=text("registered_profile_sha256");
    if(!origin(p.origin,false)||!uuid(p.org)||!uuid(p.event)||!uuid(p.device)||!ula(p.peer)||
        !hex64(p.ca_sha)||p.ca_sha!=independent_ca||hash(p.ca_der)!=p.ca_sha||!hex64(p.key_sha)||
        !hex64(p.registered_sha)||p.registered_sha!=independent_profile)deny();
    return p;
}
namespace {
void clear_secret(std::string& s)noexcept{volatile char* p=s.data();for(std::size_t i=0;i<s.size();++i)p[i]=0;s.clear();}
struct SecretWipe{std::string& s;~SecretWipe(){clear_secret(s);}};
}
BoundDeviceTransport::BoundDeviceTransport(BoundProfile p,std::shared_ptr<DeviceKey> key,lfc::owner_device::Sha256 h,std::string pin)
    :p_(std::move(p)),key_(std::move(key)),hash_(std::move(h)),tls_pin_(std::move(pin)){
    if(!p_.active()||!key_||!hash_||hash_(key_->public_spki())!=p_.key_sha||tls_pin_.size()!=52||!tls_pin_.starts_with("sha256//"))deny();
}
std::string BoundDeviceTransport::request(std::string_view path,std::string_view body,std::string_view proof,
    std::string_view challenge,std::string_view signature){
    auto login_path="/owner-login/v1/windows/devices/"+p_.device+"/";
    bool preproof=p_.registered()&&(path==login_path+"challenge"||path==login_path+"complete");
    if(!p_.active()||(preproof?!proof.empty():!proof_ok(proof))||body.empty()||body.size()>(preproof?4096u:15000u)||
       (!preproof&&path!="/owner-device/v1/challenge"&&!bound_owner_path(path))||
       (preproof&&(!challenge.empty()||!signature.empty()))||
       (challenge.empty()!=signature.empty())||(!challenge.empty()&&!hex64(challenge)))deny();
    if(!signature.empty())(void)decode64(signature,80);
    static Global global;std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> c(curl_easy_init(),curl_easy_cleanup);if(!c)deny();
    auto set=[&](CURLoption option,auto value){if(curl_easy_setopt(c.get(),option,value)!=CURLE_OK)deny();};
    std::string url=p_.origin+std::string(path),output,encoded=encode64(p_.ca_der),pem="-----BEGIN CERTIFICATE-----\n";
    for(std::size_t i=0;i<encoded.size();i+=64){pem+=encoded.substr(i,64)+"\n";}
    pem+="-----END CERTIFICATE-----\n";curl_blob ca{pem.data(),pem.size(),CURL_BLOB_COPY};
    Headers headers;headers.add("Content-Type: application/json");headers.add("Accept: application/json");headers.add("Connection: close");
    if(!preproof)headers.add("Authorization: Bearer "+std::string(proof));
    headers.add("Expect:");
    if(!challenge.empty()){headers.add("X-LFC-Challenge-ID: "+std::string(challenge));headers.add("X-LFC-Signature: "+std::string(signature));}
    set(CURLOPT_URL,url.c_str());set(CURLOPT_HTTPHEADER,headers.data);set(CURLOPT_HTTP_VERSION,CURL_HTTP_VERSION_1_1);
    set(CURLOPT_CAINFO_BLOB,&ca);set(CURLOPT_CAINFO,static_cast<char*>(nullptr));
#ifndef _WIN32
    set(CURLOPT_CAPATH,static_cast<char*>(nullptr));set(CURLOPT_NETRC,static_cast<long>(CURL_NETRC_IGNORED));
#endif
    set(CURLOPT_PINNEDPUBLICKEY,tls_pin_.c_str());set(CURLOPT_SSL_VERIFYPEER,1L);set(CURLOPT_SSL_VERIFYHOST,2L);
    set(CURLOPT_SSLVERSION,static_cast<long>(CURL_SSLVERSION_TLSv1_3|CURL_SSLVERSION_MAX_TLSv1_3));
    set(CURLOPT_SSL_OPTIONS,static_cast<long>(CURLSSLOPT_NO_PARTIALCHAIN));set(CURLOPT_PROTOCOLS_STR,"https");
    set(CURLOPT_FOLLOWLOCATION,0L);set(CURLOPT_PROXY,"");set(CURLOPT_NOPROXY,"*");
    set(CURLOPT_SSL_SESSIONID_CACHE,0L);set(CURLOPT_FRESH_CONNECT,1L);set(CURLOPT_FORBID_REUSE,1L);
    set(CURLOPT_CONNECTTIMEOUT_MS,3000L);set(CURLOPT_TIMEOUT_MS,8000L);set(CURLOPT_NOSIGNAL,1L);
    set(CURLOPT_POST,1L);set(CURLOPT_POSTFIELDS,body.data());set(CURLOPT_POSTFIELDSIZE_LARGE,static_cast<curl_off_t>(body.size()));
    set(CURLOPT_WRITEFUNCTION,append);set(CURLOPT_WRITEDATA,&output);
    if(curl_easy_perform(c.get())!=CURLE_OK){deny();}
    long status=0;char* type=nullptr;
    if(curl_easy_getinfo(c.get(),CURLINFO_RESPONSE_CODE,&status)!=CURLE_OK||curl_easy_getinfo(c.get(),CURLINFO_CONTENT_TYPE,&type)!=CURLE_OK||status!=200||!type||
        std::string_view(type)!="application/json"||output.empty())deny();
    return output;
}
std::string BoundDeviceTransport::registered_login(std::string& password,std::string& otp){
    SecretWipe pw{password},code{otp};
    registered_token_hash_.clear();registered_expiry_=0;registered_deadline_={};
    if(!p_.registered()||password.size()<15||password.size()>512||otp.size()!=6||
       otp.find_first_not_of("0123456789")!=std::string::npos)deny();
    auto base="/owner-login/v1/windows/devices/"+p_.device+"/";
    auto challenge=parse_json(request(base+"challenge","{}","")).as<Object>();
    if(challenge.size()!=2)deny();
    auto id=challenge.at("challenge_id").as<std::string>();
    if(!hex64(id))deny();
    auto message=decode64(challenge.at("message_b64").as<std::string>(),2048);
    auto expected="LFC-REGISTERED-OWNER-LOGIN-V1\n"+encode_json(Json{Object{
        {"audience",Json{std::string("lfc-owner-windows-api")}},{"challenge",Json{id}},{"device",Json{p_.device}},
        {"peer_ipv6",Json{p_.peer}},{"scope_sha256",Json{p_.registered_sha}},{"spki_sha256",Json{p_.key_sha}}}});
    if(expected!=message)deny();
    auto signature=key_->sign(expected);if(signature.size()<8||signature.size()>80)deny();
    Json fields{Object{{"challenge_id",Json{id}},{"otp",Json{otp}},{"password",Json{password}},{"signature_b64",Json{encode64(signature)}}}};
    auto& items=std::get<Object>(fields.value);
    SecretWipe field_pw{std::get<std::string>(items.at("password").value)},field_otp{std::get<std::string>(items.at("otp").value)};
    auto body=encode_json(fields);SecretWipe body_guard{body};
    auto reply=request(base+"complete",body,"");SecretWipe reply_guard{reply};
    auto value=parse_json(reply);auto& result=std::get<Object>(value.value);
    auto& token=std::get<std::string>(result.at("access_token").value);SecretWipe token_guard{token};
    auto expires=result.at("expires_at").as<std::int64_t>(),now=std::time(nullptr);
    if(result.size()!=4||result.at("client").as<std::string>()!="windows"||result.at("realm").as<std::string>()!="owner"||
       !proof_ok(token)||expires<=now||expires-now>300)deny();
    registered_token_hash_=hash_(token);registered_expiry_=expires;
    registered_deadline_=std::chrono::steady_clock::now()+std::chrono::seconds(expires-now);
    return token;
}
bool BoundDeviceTransport::registered_fresh_check()const noexcept{
    const auto now=std::time(nullptr);
    return p_.registered()&&!registered_token_hash_.empty()&&now>0&&registered_expiry_-now>=240
        &&registered_expiry_-now<=300&&registered_deadline_-std::chrono::steady_clock::now()>=std::chrono::seconds(240);
}
std::string BoundDeviceTransport::post(std::string_view path,std::string_view body,std::string_view proof){
    constexpr std::string_view audience="lfc-owner-windows-api";
    auto scope="/owner/v1/windows/orgs/"+p_.org+"/events/"+p_.event+"/devices/"+p_.device+"/";
    if(!path.starts_with(scope))deny();
    if(p_.registered()){
        auto cmd=path.substr(scope.size());
        if(registered_token_hash_.empty()||!proof_ok(proof)||hash_(proof)!=registered_token_hash_||
           std::time(nullptr)>=registered_expiry_||std::chrono::steady_clock::now()>=registered_deadline_||
           (cmd!="enroll"&&cmd!="session-open"&&cmd!="session-status"&&cmd!="session-close"&&cmd!="update-status"
              &&cmd!="bench-check-review"&&cmd!="bench-check-queue"&&cmd!="server-diagnostics"&&cmd!="db-status")
           ||(cmd=="bench-check-queue"&&!registered_fresh_check()))deny();
        if(cmd=="db-status"){
            const auto data=parse_json(body).as<Object>();
            if(data.size()!=3||!data.contains("session")||!data.contains("inventory_view")||!data.contains("target_id")||
                !proof_ok(data.at("session").as<std::string>())||data.at("inventory_view").as<std::string>()!="owning-stores"||
                data.at("target_id").as<std::string>()!=p_.event)deny();
        }
    }
    (void)lfc::owner_device::request_digest(path,body,audience,p_.device,hash_);
    auto envelope=encode_json(Json{Object{{"body_b64",Json{encode64(body)}},{"path",Json{std::string(path)}}}});
    auto challenge=parse_json(request("/owner-device/v1/challenge",envelope,proof)).as<Object>();
    if(challenge.size()!=2)deny();
    auto id=challenge.at("challenge_id").as<std::string>();
    auto message=decode64(challenge.at("message_b64").as<std::string>(),2048);
    auto verified=lfc::owner_device::verified_transcript(id,message,audience,p_.device,p_.peer,p_.key_sha,proof,path,body,key_->public_spki(),hash_);
    auto signature=key_->sign(verified);if(signature.size()<8||signature.size()>80)deny();
    return request(path,body,proof,id,encode64(signature));
}
}
