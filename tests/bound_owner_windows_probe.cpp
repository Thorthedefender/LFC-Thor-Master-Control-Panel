#include "../native/windows/connector/bound_transport.hpp"
#include "../native/windows/api/client.hpp"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <array>
#include <cassert>
#include <fstream>
#include <iostream>
#include <iterator>
#include <memory>
#include <stdexcept>
using namespace lfc::owner;
std::string read(const std::string& p){std::ifstream f(p,std::ios::binary);if(!f)throw std::runtime_error("file");return {std::istreambuf_iterator<char>(f),{}};}
std::string digest(std::string_view raw){
    unsigned char out[32];unsigned n=0;if(EVP_Digest(raw.data(),raw.size(),out,&n,EVP_sha256(),nullptr)!=1||n!=32)throw std::runtime_error("digest");
    return {reinterpret_cast<char*>(out),32};
}
std::string hash(std::string_view raw){
    auto d=digest(raw);std::string h;for(unsigned char b:d){h+="0123456789abcdef"[b>>4];h+="0123456789abcdef"[b&15];}return h;
}
std::string spki_pin(std::string_view der){
    auto p=reinterpret_cast<const unsigned char*>(der.data());
    std::unique_ptr<X509,decltype(&X509_free)> cert(d2i_X509(nullptr,&p,static_cast<long>(der.size())),X509_free);
    if(!cert)throw std::runtime_error("cert");
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key(X509_get_pubkey(cert.get()),EVP_PKEY_free);
    unsigned char* out=nullptr;int n=i2d_PUBKEY(key.get(),&out);if(n<=0)throw std::runtime_error("spki");
    std::string raw(reinterpret_cast<char*>(out),static_cast<std::size_t>(n));OPENSSL_free(out);
    return "sha256//"+encode64(digest(raw));
}
class TestKey final: public DeviceKey {
    std::unique_ptr<EVP_PKEY,decltype(&EVP_PKEY_free)> key_{nullptr,EVP_PKEY_free};
    std::string pub_;
public:
    TestKey(std::string priv,std::string pub):pub_(std::move(pub)){
        auto p=reinterpret_cast<const unsigned char*>(priv.data());key_.reset(d2i_AutoPrivateKey(nullptr,&p,static_cast<long>(priv.size())));if(!key_)throw std::runtime_error("key");}
    std::string public_spki()const override{return pub_;}
    std::string sign(std::string_view raw)const override{
        std::unique_ptr<EVP_MD_CTX,decltype(&EVP_MD_CTX_free)> ctx(EVP_MD_CTX_new(),EVP_MD_CTX_free);
        if(!ctx||EVP_DigestSignInit(ctx.get(),nullptr,EVP_sha256(),nullptr,key_.get())!=1)throw std::runtime_error("sign init");
        std::size_t n=0;auto p=reinterpret_cast<const unsigned char*>(raw.data());if(EVP_DigestSign(ctx.get(),nullptr,&n,p,raw.size())!=1)throw std::runtime_error("sign size");
        std::string bytes(n,'\0');if(EVP_DigestSign(ctx.get(),reinterpret_cast<unsigned char*>(bytes.data()),&n,p,raw.size())!=1)throw std::runtime_error("sign");
        bytes.resize(n);return bytes;
    }
};
int main(int argc,char**argv){
    if(argc!=2){return 2;}
    std::string root=argv[1],proof=read(root+"/proof.txt"),raw=read(root+"/profile.json");
    auto profile=parse_bound_profile(raw,read(root+"/independent.txt"),hash,true);
    auto key=std::make_shared<TestKey>(read(root+"/test-private.der"),read(root+"/public.der"));
    auto wrong=profile;wrong.peer="fd12::99";
    bool denied=false;try{BoundDeviceTransport transport(wrong,key,hash,spki_pin(profile.ca_der));OwnerClient client(transport,{profile.org,profile.event,profile.device},proof);client.enroll();}
    catch(const std::exception&){denied=true;}assert(denied);
    BoundDeviceTransport transport(profile,key,hash,spki_pin(profile.ca_der));
    OwnerClient client(transport,{profile.org,profile.event,profile.device},proof);
    client.enroll();client.open();assert(client.status().as<Object>().at("state").as<std::string>()=="verified");
    assert(client.targets().as<Object>().at("targets").as<Array>().size()==3);client.sign_out();assert(!client.active());
    std::cout<<"Actual C++ bound owner transport: TLS, exact signed challenge, scoped status and logout; wrong peer denied.\n";
}
