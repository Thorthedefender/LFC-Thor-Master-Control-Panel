#include "transport.hpp"
#include <curl/curl.h>
#include <memory>
#include <stdexcept>

namespace lfc::owner {
namespace {
std::size_t append(char* ptr,std::size_t size,std::size_t count,void* userdata){
    auto& body=*static_cast<std::string*>(userdata);
    if(size!=0&&count>262144/size)return 0;
    auto n=size*count;if(n>262144-body.size())return 0;
    try{body.append(ptr,n);return n;}catch(...){return 0;}
}
struct Global {Global(){if(curl_global_init(CURL_GLOBAL_DEFAULT)!=CURLE_OK)throw std::runtime_error("TLS init failed");}~Global(){curl_global_cleanup();}};
}
CurlTransport::CurlTransport(std::string origin,std::string ca):origin_(std::move(origin)),ca_(std::move(ca)){
    if(!local_origin(origin_)||ca_.empty())throw std::invalid_argument("Test TLS origin/certificate required");
}
std::string CurlTransport::post(std::string_view path,std::string_view body,std::string_view proof){
    if(!owner_path(path)||!valid_proof(proof)||body.size()>8192)throw std::invalid_argument("Invalid request");
    static Global global;
    std::unique_ptr<CURL,decltype(&curl_easy_cleanup)> c(curl_easy_init(),curl_easy_cleanup);
    if(!c)throw std::runtime_error("TLS unavailable");
    std::string url=origin_+std::string(path),result;curl_slist* list=nullptr;
    auto add=[&](const std::string& h){auto* n=curl_slist_append(list,h.c_str());if(!n){curl_slist_free_all(list);list=nullptr;throw std::runtime_error("Headers unavailable");}list=n;};
    add("Content-Type: application/json");add("Accept: application/json");add("Authorization: Bearer "+std::string(proof));
    std::unique_ptr<curl_slist,decltype(&curl_slist_free_all)> headers(list,curl_slist_free_all);
    curl_easy_setopt(c.get(),CURLOPT_URL,url.c_str());curl_easy_setopt(c.get(),CURLOPT_HTTPHEADER,headers.get());
    curl_easy_setopt(c.get(),CURLOPT_POST,1L);curl_easy_setopt(c.get(),CURLOPT_POSTFIELDS,body.data());
    curl_easy_setopt(c.get(),CURLOPT_POSTFIELDSIZE_LARGE,static_cast<curl_off_t>(body.size()));
    curl_easy_setopt(c.get(),CURLOPT_WRITEFUNCTION,append);curl_easy_setopt(c.get(),CURLOPT_WRITEDATA,&result);
    curl_easy_setopt(c.get(),CURLOPT_CAINFO,ca_.c_str());curl_easy_setopt(c.get(),CURLOPT_SSL_VERIFYPEER,1L);curl_easy_setopt(c.get(),CURLOPT_SSL_VERIFYHOST,2L);
    curl_easy_setopt(c.get(),CURLOPT_SSLVERSION,CURL_SSLVERSION_TLSv1_2);
    curl_easy_setopt(c.get(),CURLOPT_FOLLOWLOCATION,0L);curl_easy_setopt(c.get(),CURLOPT_PROTOCOLS_STR,"https");
    curl_easy_setopt(c.get(),CURLOPT_PROXY,"");curl_easy_setopt(c.get(),CURLOPT_CONNECTTIMEOUT_MS,3000L);curl_easy_setopt(c.get(),CURLOPT_TIMEOUT_MS,5000L);
    if(curl_easy_perform(c.get())!=CURLE_OK)throw std::runtime_error("Owner TLS unavailable");
    long status=0;curl_easy_getinfo(c.get(),CURLINFO_RESPONSE_CODE,&status);
    char* content=nullptr;curl_easy_getinfo(c.get(),CURLINFO_CONTENT_TYPE,&content);
    if(status!=200||!content||std::string_view(content)!="application/json")throw std::runtime_error("Owner request denied or unavailable");
    return result;
}
}
