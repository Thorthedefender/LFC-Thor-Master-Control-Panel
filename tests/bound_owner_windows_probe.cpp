#include "../native/windows/connector/bound_transport.hpp"
#include "../native/windows/api/client.hpp"
#include "../native/windows/api/host_sample.hpp"
#include "../native/windows/api/report_view.hpp"
#include "../native/windows/api/operation_journal.hpp"
#include "windows_level0_selection.hpp"
#include "windows_bench_check.hpp"
#include <openssl/evp.h>
#include <openssl/x509.h>
#include <array>
#include <cassert>
#include <ctime>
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
class Journal final:public OperationJournal{
    Scope scope_;std::string raw_;
public:
    explicit Journal(Scope scope):scope_(std::move(scope)){}
    std::optional<Pending> read()override{return raw_.empty()?std::optional<Pending>{}:decode_record(raw_,scope_,"synthetic");}
    void save(const Pending& p)override{raw_=encode_record(p,scope_,"synthetic");}
};
int main(int argc,char**argv){
    windows_bench_check_test::run();
    if(argc!=2&&argc!=3&&argc!=5){return 2;}
    if(argc==5&&std::string(argv[2])!="registered-reports"){return 2;}
    test_level0::run();
    std::string root=argv[1];
    if(argc>=3&&(std::string(argv[2])=="registered"||std::string(argv[2])=="registered-wake"||std::string(argv[2])=="registered-diagnostics"||std::string(argv[2])=="registered-both"||std::string(argv[2])=="registered-reports"||std::string(argv[2])=="registered-no-reports"||std::string(argv[2])=="registered-inventory"||std::string(argv[2])=="registered-no-inventory")){
        auto raw=read(root+"/profile.json"),ca=read(root+"/independent.txt"),pin=read(root+"/profile-pin.txt");
        bool denied=false;try{(void)parse_registered_profile(raw,ca,std::string(64,'0'),hash);}catch(...){denied=true;}assert(denied);
        auto profile=parse_registered_profile(raw,ca,pin,hash);
        auto key=std::make_shared<TestKey>(read(root+"/test-private.der"),read(root+"/public.der"));
        // Actual TLS loopback fixture only; production parser rejected loopback.
        profile.origin=read(root+"/origin.txt");
        auto wrong=profile;wrong.registered_sha=std::string(64,'0');
        auto password=std::string("synthetic long owner password"),otp=read(root+"/otp.txt");
        denied=false;try{BoundDeviceTransport transport(wrong,key,hash,spki_pin(profile.ca_der));(void)transport.registered_login(password,otp);}catch(...){denied=true;}
        assert(denied&&password.empty()&&otp.empty());
        BoundDeviceTransport transport(profile,key,hash,spki_pin(profile.ca_der));
        assert(transport.registered_mode()&&!transport.bound_level0()&&transport.bound_bench_check()&&!transport.registered_fresh_check());
        password="synthetic long owner password";otp=read(root+"/otp.txt");
        auto proof=transport.registered_login(password,otp);assert(password.empty()&&otp.empty());
        OwnerClient client(transport,{profile.org,profile.event,profile.device},proof);
        client.enroll();client.open();assert(client.status().as<Object>().at("state").as<std::string>()=="verified");
        bool inventory_mode=std::string(argv[2])=="registered-inventory"||std::string(argv[2])=="registered-no-inventory";
        if(!inventory_mode)assert(!client.update_status().empty());
        if(std::string(argv[2])=="registered-diagnostics"||std::string(argv[2])=="registered-both"){
            auto sample=client.registered_host_diagnostics();
            assert(sample.find("Worker health not verified")!=std::string::npos&&sample.find("Load average")!=std::string::npos);
            auto data=client.server_diagnostics(profile.event).as<Object>();
            data["worker_health_verified"]=Json{true};
            denied=false;try{(void)registered_host_diagnostics_text(Json{data},profile.org,profile.event,std::time(nullptr));}catch(...){denied=true;}assert(denied);
            denied=false;try{(void)client.server_diagnostics("11111111-1111-4111-8111-111111111111");}catch(...){denied=true;}assert(denied);
        }else{
            denied=false;try{(void)client.registered_host_diagnostics();}catch(...){denied=true;}assert(denied);
        }
        if(std::string(argv[2])=="registered-reports"){
            auto display=client.registered_update_reports();
            assert(display.find("READ ONLY")!=std::string::npos);
            if(argc==5){
                assert(display.find(std::string("UPDATE_ROLLBACK_VERIFIED | sequence ")+argv[3]+"\n")!=std::string::npos);
                assert(display.find(std::string("UPDATE_ACTIVATED | sequence ")+argv[4]+"\n")!=std::string::npos);
            }else{assert(display.find("UPDATE_ROLLBACK_VERIFIED | sequence 1\n")!=std::string::npos);}
            auto ts=static_cast<std::int64_t>(std::time(nullptr));
            Object test{{"schema_version",Json{std::int64_t(1)}},{"profile",Json{std::string("test")}},{"status",Json{std::string("busy")}},
                {"observed_at",Json{ts}},{"rows",Json{Array{}}},{"live_health_verified",Json{false}},{"operations_enabled",Json{false}}};
            Object envelope{{"target_id",Json{profile.event}},{"reports",Json{test}}};
            assert(registered_reports_text(Json{envelope},profile.event,ts).find("busy")!=std::string::npos);
            for(auto state:{"busy","unavailable"}){
                test["status"]=Json{std::string(state)};test["rows"]=Json{Array{Json{Object{}}}};envelope["reports"]=Json{test};
                denied=false;try{(void)registered_reports_text(Json{envelope},profile.event,ts);}catch(...){denied=true;}assert(denied);
            }
            test["rows"]=Json{Array{}};test["observed_at"]=Json{ts-31};envelope["reports"]=Json{test};
            denied=false;try{(void)registered_reports_text(Json{envelope},profile.event,ts);}catch(...){denied=true;}assert(denied);
        }else{
            denied=false;try{(void)client.registered_update_reports();}catch(...){denied=true;}assert(denied);
        }
        if(inventory_mode){
            if(std::string(argv[2])=="registered-inventory"){
                auto display=client.registered_store_inventory();
                assert(display.find("READ ONLY")!=std::string::npos&&display.find("Staff | Integrity verified")!=std::string::npos&&
                       display.find("Migration 19")!=std::string::npos&&display.find("Registration | Integrity verified")!=std::string::npos&&display.find("Migration 14")!=std::string::npos&&display.find("Website | Integrity verified")!=std::string::npos);
            }else{denied=false;try{(void)client.registered_store_inventory();}catch(...){denied=true;}assert(denied);}
            denied=false;try{(void)client.database_status(profile.event);}catch(...){denied=true;}assert(denied);
        }
        denied=false;try{client.targets();}catch(...){denied=true;}assert(denied);
        const std::string request="44444444-4444-4444-8444-444444444444";
        denied=false;try{client.bench_check_review(request);}catch(...){denied=true;}assert(denied);
        Journal journal({profile.org,profile.event,profile.device});client.attach_recovery(&journal);
        if(std::string(argv[2])=="registered-wake"||std::string(argv[2])=="registered-both"){
            assert(client.fresh_registered_check());
            auto reviewed=client.bench_check_review(request);
            assert(reviewed.as<Object>().at("state").as<std::string>()=="previewed"&&!journal.read()&&!client.can_approve());
            auto result=client.bench_check_queue();
            assert(result.as<Object>().at("state").as<std::string>()=="completed");
            assert(result.as<Object>().at("receipt").as<Object>().at("status").as<std::string>()=="queued");
            assert(!result.as<Object>().at("activation_authorized").as<bool>()&&!result.as<Object>().at("actions_dispatch_authorized").as<bool>());
            assert(journal.read()->operation==request&&journal.read()->state=="completed");
            assert(encode_json(client.bench_check_queue())==encode_json(result));
        }else{
            denied=false;try{client.bench_check_review(request);}catch(...){denied=true;}assert(denied&&!journal.read());
        }
        client.sign_out();assert(!client.active());
        denied=false;try{OwnerClient replay(transport,{profile.org,profile.event,profile.device},proof);replay.enroll();}catch(...){denied=true;}assert(denied);
        wipe(proof);std::cout<<"Actual registered Windows portable TLS, pinned challenge, fresh MFA, restricted status/optional check and logout passed.\n";return 0;
    }
    std::string proof=read(root+"/proof.txt"),raw=read(root+"/profile.json");
    auto profile=parse_bound_profile(raw,read(root+"/independent.txt"),hash,true);
    auto key=std::make_shared<TestKey>(read(root+"/test-private.der"),read(root+"/public.der"));
    auto wrong=profile;wrong.peer="fd12::99";
    bool denied=false;try{BoundDeviceTransport transport(wrong,key,hash,spki_pin(profile.ca_der));OwnerClient client(transport,{profile.org,profile.event,profile.device},proof);client.enroll();}
    catch(const std::exception&){denied=true;}assert(denied);
    BoundDeviceTransport transport(profile,key,hash,spki_pin(profile.ca_der));
    OwnerClient client(transport,{profile.org,profile.event,profile.device},proof);
    client.enroll();client.open();assert(client.status().as<Object>().at("state").as<std::string>()=="verified");
    assert(client.targets().as<Object>().at("targets").as<Array>().size()==3);
    if(argc==3&&std::string(argv[2])=="bench-check"){
        std::string op="44444444-4444-4444-8444-444444444444";bool denied=false;
        try{client.bench_check_review(op);}catch(...){denied=true;}assert(denied);
        Journal journal({profile.org,profile.event,profile.device});client.attach_recovery(&journal);
        auto review=client.bench_check_review(op);assert(review.as<Object>().at("state").as<std::string>()=="previewed"&&!client.can_approve()&&client.can_execute());
        assert(client.bench_check_queue().as<Object>().at("state").as<std::string>()=="unknown"&&journal.read()->state=="uncertain");
        client.sign_out();OwnerClient recovered(transport,{profile.org,profile.event,profile.device},proof);
        recovered.enroll();recovered.open();recovered.attach_recovery(&journal);assert(recovered.pending_operation()==op&&recovered.pending_blocks_new());
        auto result=recovered.bench_check_queue();assert(result.as<Object>().at("state").as<std::string>()=="completed");
        assert(result.as<Object>().at("receipt").as<Object>().at("status").as<std::string>()=="queued");
        assert(journal.read()->state=="completed"&&!recovered.pending_blocks_new());
        assert(recovered.bench_check_queue().as<Object>().at("state").as<std::string>()=="completed");
        recovered.sign_out();std::cout<<"Actual bound C++ TLS bench-check review, unknown receipt, exact journal recovery and terminal replay passed.\n";return 0;
    }
    Journal journal({profile.org,profile.event,profile.device});client.attach_recovery(&journal);
    auto choices=client.device_admin_list();assert(choices.options.size()==1&&choices.options[0].action=="add");
    auto target=choices.options[0].target;
    denied=false;try{client.level0_preview("11111111-1111-4111-8111-111111111111","add","22222222-2222-4222-8222-222222222222");}catch(...){denied=true;}assert(denied);
    auto preview=client.level0_preview("11111111-1111-4111-8111-111111111111","add",target);
    assert(preview.as<Object>().at("state").as<std::string>()=="previewed"&&client.pending_summary().find("SHA256")!=std::string::npos);
    assert(client.approve().as<Object>().at("state").as<std::string>()=="approved");
    assert(journal.read()->lane==Lane::device_admin);
    assert(client.execute().as<Object>().at("state").as<std::string>()=="completed");
    auto updated=client.device_admin_list();assert(updated.options.size()==1&&updated.options[0].target==target&&updated.options[0].action=="remove");
    client.level0_preview("33333333-3333-4333-8333-333333333333","remove",target);client.approve();
    assert(client.execute().as<Object>().at("state").as<std::string>()=="completed");
    assert(client.device_admin_list().options.empty());
    assert(!owner_path("/owner/v1/windows/orgs/"+profile.org+"/events/"+profile.event+"/devices/"+profile.device+"/device-admin-list"));
    assert(bound_owner_path("/owner/v1/windows/orgs/"+profile.org+"/events/"+profile.event+"/devices/"+profile.device+"/device-admin-list"));
    if(argc==3){
        auto releases=client.promotion_list();assert(!releases.options.empty());
        auto selected=releases.options.front();assert(selected.action=="promote");
        client.level0_preview("44444444-4444-4444-8444-444444444444",selected.action,selected.target);
        assert(client.pending_summary().find("SIMULATION")!=std::string::npos);
        client.approve();assert(journal.read()->lane==Lane::promotion&&journal.read()->target==selected.target);
        assert(client.execute().as<Object>().at("state").as<std::string>()=="completed");
        auto after=client.promotion_list();bool found=false;
        for(auto& row:after.options)if(row.target==selected.target&&row.action=="rollback"){
            found=true;client.level0_preview("55555555-5555-4555-8555-555555555555",row.action,row.target);break;
        }
        assert(found);client.approve();assert(client.execute().as<Object>().at("state").as<std::string>()=="completed");
    }
    client.sign_out();assert(!client.active());
    std::cout<<"Actual C++ bound owner transport: TLS, exact signed challenge, scoped status and logout; wrong peer, stale generation/eligibility/baseline and changed rollback preview denied.\n";
}
