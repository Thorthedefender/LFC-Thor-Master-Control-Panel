#pragma once
// Synthetic transport regression: prove drift is rejected on fresh read before
// any preview is requested, and changed rollback plan is rejected after preview.
#include "../native/windows/api/client.hpp"
#include <cassert>
#include <ctime>

namespace test_level0 {
using namespace lfc::owner;
inline Json text(std::string v){return Json{std::move(v)};}
inline Json projection(std::string_view target,int seq,char hash){
    std::vector<std::string> names;
    if(target=="main-server")names={"foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared","staff-service","registration-service","owner-service"};
    else if(target=="website")names={"website-service"};
    else if(target=="staff-windows")names={"staff-windows"};
    else names={"attendee-staff-android"};
    Object lanes;
    for(auto& n:names)lanes.emplace(n,Json{Object{{"version",text("test")},{"sha256",text(std::string(64,hash))},{"dependencies",Json{Array{}}}}});
    return Json{Object{{"release_id",text(seq==1?"11111111-1111-4111-8111-111111111111":"22222222-2222-4222-8222-222222222222")},
        {"manifest_sha256",text(std::string(64,hash))},{"sequence",Json{std::int64_t(seq)}},{"lanes",Json{lanes}}}};
}
inline Json listing(char rollback,bool eligible,char other='b'){
    Array rows;
    for(auto t:{"main-server","website","staff-windows","ordinary-android"}){
        bool main=std::string_view(t)=="main-server";
        auto current=projection(t,2,std::string_view(t)=="website"?other:'b');
        rows.push_back(Json{Object{{"target",text(t)},{"installed",current},{"candidate",current},
            {"rollback",projection(t,1,main?rollback:'a')},{"compatible",Json{true}},{"promote_eligible",Json{false}},
            {"rollback_eligible",Json{main&&eligible}}}});
    }
    return Json{Object{{"simulation_only",Json{true}},{"production_install_allowed",Json{false}},{"targets",Json{rows}}}};
}
inline Json device_list(std::int64_t generation){
    return Json{Object{{"generation",Json{generation}},{"reconciliation_required",Json{false}},
        {"registered",Json{Array{}}},{"candidates",Json{Array{Json{Object{
            {"device_id",text("33333333-3333-4333-8333-333333333333")},{"client",text("windows")},
            {"ipv6",text("fd12::12")},{"spki_sha256",text(std::string(64,'a'))}}}}}}}};
}
class Mock final:public Transport {
public:
    Scope scope{"11111111-1111-4111-8111-111111111111","22222222-2222-4222-8222-222222222222","44444444-4444-4444-8444-444444444444"};
    std::int64_t expires=std::time(nullptr)+90,generation=1;
    int previews=0,lists=0;
    char rollback='a',plan_hash='a',other='b',before_other='b';bool eligible=true;
    bool bound_level0()const noexcept override{return true;}
    std::string post(std::string_view path,std::string_view raw,std::string_view)override{
        auto command=path.substr(path.rfind('/')+1);auto request=parse_json(raw).as<Object>();
        if(command=="session-open")return encode_json(Json{Object{{"session",text(std::string(43,'a'))},{"expires_at_epoch",Json{expires}}}});
        if(command=="session-status")return encode_json(Json{Object{{"state",text("verified")},{"client",text("windows")},
            {"org_id",text(scope.org)},{"event_id",text(scope.event)},{"device_id",text(scope.device)},
            {"owner_mfa",Json{true}},{"owner_operations_enabled",Json{false}},{"expires_at_epoch",Json{expires}}}});
        if(command=="promotion-list"){++lists;return encode_json(listing(rollback,eligible,other));}
        if(command=="device-admin-list"){++lists;return encode_json(device_list(generation));}
        if(command=="promotion-preview"){
            ++previews;
            auto before=level0::promotion_before_vector(listing(rollback,eligible,before_other));
            return encode_json(Json{Object{{"operation_id",request.at("operation_id")},{"target_id",request.at("target")},
                {"digest",text(std::string(64,'f'))},{"state",text("previewed")},{"client",text("windows")},
                {"org_id",text(scope.org)},{"event_id",text(scope.event)},{"device_id",text(scope.device)},
                {"actor_id",text(scope.device)},{"expires_at_epoch",Json{expires}},{"before",before},
                {"plan",Json{Object{{"target",request.at("target")},{"direction",request.at("direction")},
                    {"before",projection("main-server",2,'b')},{"selected",projection("main-server",1,plan_hash)},
                    {"affected_other_targets",Json{Array{}}},{"simulation_only",Json{true}},{"production_install_allowed",Json{false}}}}}}});
        }
        throw std::runtime_error("Unexpected mock command");
    }
};
class Journal final:public OperationJournal{
public:
    std::optional<Pending> read()override{return {};}
    void save(const Pending&)override{throw std::runtime_error("Unexpected mutation");}
};
inline void run(){
    Mock transport;Journal journal;OwnerClient client(transport,transport.scope,std::string(43,'a'));
    client.open();client.attach_recovery(&journal);
    auto denied=[&](auto action){bool caught=false;try{action();}catch(...){caught=true;}assert(caught&&!client.has_pending());};
    auto preview=[&]{client.level0_preview("55555555-5555-4555-8555-555555555555","rollback","main-server");};
    auto initial=client.promotion_list();assert(initial.options.size()==1&&initial.text.find("Rollback")!=std::string::npos);
    transport.rollback='c';denied(preview);assert(transport.previews==0&&transport.lists==2);
    transport.rollback='a';denied(preview);assert(transport.previews==0&&transport.lists==2); // consumed, no silent reselection
    client.promotion_list();transport.eligible=false;denied(preview);assert(transport.previews==0);
    transport.eligible=true;client.promotion_list();transport.other='c';denied(preview);assert(transport.previews==0);
    transport.other='b';client.promotion_list();transport.before_other='c';denied(preview);assert(transport.previews==1);
    transport.before_other='b';client.promotion_list();transport.plan_hash='c';denied(preview);assert(transport.previews==2);
    client.device_admin_list();++transport.generation;
    denied([&]{client.level0_preview("55555555-5555-4555-8555-555555555555","add","33333333-3333-4333-8333-333333333333");});
    assert(transport.previews==2);
    transport.plan_hash='a';client.promotion_list();preview();assert(client.has_pending()&&client.pending_summary().find(std::string(64,'a'))!=std::string::npos);
}
}
