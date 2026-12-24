#include "client.hpp"
#include "bench_check.hpp"
#include "update_status.hpp"
#include "host_sample.hpp"
#include "report_view.hpp"
#include "store_inventory_view.hpp"
#include <chrono>
#include <regex>
#include <stdexcept>
namespace lfc::owner {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Owner scope, response or action denied");}
std::int64_t now(){return std::chrono::duration_cast<std::chrono::seconds>(std::chrono::system_clock::now().time_since_epoch()).count();}
std::string lane_name(Lane lane){switch(lane){case Lane::server:return "server";case Lane::application:return "app";case Lane::database:return "db";case Lane::device_admin:return "device-admin";case Lane::promotion:return "promotion";case Lane::bench_check:return "bench-check";}deny();}
void require_id(std::string_view s){if(!uuid(s))deny();}
std::string string_field(const Json& body,const char* key){return body.as<Object>().at(key).as<std::string>();}
}
bool uuid(std::string_view s){static const std::regex r("[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}");return std::regex_match(s.begin(),s.end(),r);}
bool hash256(std::string_view s){static const std::regex r("[a-f0-9]{64}");return std::regex_match(s.begin(),s.end(),r);}
void wipe(std::string& value)noexcept{volatile char* p=value.data();for(std::size_t n=0;n<value.size();++n)p[n]=0;value.clear();}
OwnerClient::OwnerClient(Transport& transport,Scope scope,std::string proof):transport_(transport),scope_(std::move(scope)),proof_(std::move(proof)){
    if(!uuid(scope_.org)||!uuid(scope_.event)||!uuid(scope_.device)||!valid_proof(proof_)){wipe(proof_);deny();}
}
OwnerClient::~OwnerClient(){wipe(proof_);wipe(session_);}
bool OwnerClient::active()const noexcept{return !session_.empty()&&now()<expiry_;}
Json OwnerClient::call(std::string_view command,Object fields,bool protected_call){
    if(protected_call){if(!active())deny();fields.emplace("session",Json{session_});}
    auto route="/owner/v1/windows/orgs/"+scope_.org+"/events/"+scope_.event+"/devices/"+scope_.device+"/"+std::string(command);
    const bool wake=command=="bench-check-review"||command=="bench-check-queue";
    if(!owner_path(route)&&!((transport_.bound_level0()||(wake&&transport_.bound_bench_check()))&&bound_owner_path(route)))deny();
    auto request=encode_json(Json{fields});
    try{auto raw=transport_.post(route,request,proof_);wipe(request);return parse_json(raw);}
    catch(...){wipe(request);throw;}
}
void OwnerClient::attach_recovery(OperationJournal* journal){
    if(!active()||pending_)deny();
    journal_required_=true;journal_ready_=false;journal_=journal;
    if(journal_)try{pending_=journal_->read();journal_ready_=true;}catch(...){/* Preserve unreadable journal; read-only. */}
}
std::string OwnerClient::pending_summary()const{
    if(!recovery_available())return "Operation recovery unavailable; read-only.";
    return pending_?pending_->summary+"\nRecovery state: "+pending_->state:std::string{};
}
Json OwnerClient::enroll(){auto result=call("enroll",{},false);if(string_field(result,"state")!="enrolled")deny();return result;}
void OwnerClient::validate_session(const Json& body){
    auto& obj=body.as<Object>();
    auto limit=obj.at("expires_at_epoch").as<std::int64_t>();
    if(string_field(body,"state")!="verified"||string_field(body,"client")!="windows"||string_field(body,"org_id")!=scope_.org||
        string_field(body,"event_id")!=scope_.event||string_field(body,"device_id")!=scope_.device||!obj.at("owner_mfa").as<bool>()||
        obj.at("owner_operations_enabled").as<bool>()||limit<=now()||limit>expiry_)deny();
    expiry_=limit;
}
Json OwnerClient::open(){
    wipe(session_);pending_.reset();level0_options_.clear();level0_report_.reset();options_until_={};expiry_=0;if(journal_required_)journal_ready_=false;
    auto body=call("session-open",{},false);
    session_=string_field(body,"session");expiry_=body.as<Object>().at("expires_at_epoch").as<std::int64_t>();
    if(session_.size()!=43||!valid_proof(session_)||expiry_<=now()||expiry_>now()+300){wipe(session_);expiry_=0;deny();}
    try{return status();}catch(...){wipe(session_);expiry_=0;throw;}
}
Json OwnerClient::status(){auto value=call("session-status",{});validate_session(value);return value;}
Json OwnerClient::step_up(){auto value=call("step-up",{});if(string_field(value,"state")!="fresh"||value.as<Object>().at("owner_operations_enabled").as<bool>())deny();return value;}
void OwnerClient::sign_out(bool revoke)noexcept{
    try{if(active())call(revoke?"revoke":"session-close",{});}catch(...){}
    wipe(proof_);wipe(session_);expiry_=0;pending_.reset();level0_options_.clear();level0_report_.reset();options_until_={};
}
Json OwnerClient::summary_status(){
    auto body=call("summary-status",{});auto& root=body.as<Object>();
    auto overall=string_field(body,"status");
    auto sampled=root.at("sampled_at_epoch").as<std::int64_t>();const auto clock=now();if(sampled<clock-30||sampled>clock+5)deny();
    if(string_field(body,"org_id")!=scope_.org||string_field(body,"event_id")!=scope_.event||
       (overall!="ready"&&overall!="partial"&&overall!="unavailable"))deny();
    auto& providers=root.at("providers").as<Object>();
    if(providers.size()!=2)deny();
    unsigned count=0;
    for(auto provider:{"LFC-Staff-System","LFC-Reg-System"}){
        auto& section=providers.at(provider);auto& row=section.as<Object>();
        auto status=string_field(section,"status");
        if(status=="ready"){auto& data=row.at("data");if(row.size()!=2||string_field(data,"provider")!=provider||string_field(data,"org_id")!=scope_.org||string_field(data,"event_id")!=scope_.event)deny();++count;}
        else if(status!="unavailable"||row.size()!=1)deny();
    }
    const auto& aligned=root.at("reference_aligned").value;
    if(count==2){if(!std::holds_alternative<bool>(aligned)||overall!=(std::get<bool>(aligned)?"ready":"partial"))deny();}
    else if(!std::holds_alternative<std::nullptr_t>(aligned)||overall!=(count==1?"partial":"unavailable"))deny();
    return body;
}
std::string OwnerClient::update_status(){return update_status_text(call("update-status",{}),scope_.org,scope_.event,now());}
Json OwnerClient::targets(){return call("targets-list",{});}
Json OwnerClient::target_status(std::string target){require_id(target);auto v=call("target-status",{{"target_id",Json{target}}});if(string_field(v,"target_id")!=target)deny();return v;}
Json OwnerClient::server_diagnostics(std::string target){require_id(target);return call("server-diagnostics",{{"target_id",Json{target}}});}
std::string OwnerClient::registered_update_reports(){if(!transport_.registered_mode())deny();return registered_reports_text(call("update-status",{{"report_view",Json{std::string("recent-outcomes")}},{"target_id",Json{scope_.event}}}),scope_.event,now());}
std::string OwnerClient::registered_store_inventory(){if(!transport_.registered_mode())deny();return registered_store_inventory_text(call("db-status",{{"inventory_view",Json{std::string("owning-stores")}},{"target_id",Json{scope_.event}}}),scope_.event,now());}
std::string OwnerClient::registered_host_diagnostics(){if(!transport_.registered_mode())deny();return registered_host_diagnostics_text(server_diagnostics(scope_.event),scope_.org,scope_.event,now());}
std::string OwnerClient::server_diagnostics_display(std::string target){auto body=server_diagnostics(target);return server_diagnostics_text(body,scope_.org,scope_.event,target,now());}
Json OwnerClient::server_config(std::string target,std::int64_t interval,std::int64_t timeout){
    require_id(target);if(interval<50||interval>500||timeout<500||timeout<interval*4||timeout>5000)deny();
    return call("server-config-preview",{{"target_id",Json{target}},{"proposed",Json{Object{{"heartbeat_interval_ms",Json{interval}},{"health_timeout_ms",Json{timeout}}}}}});
}
Json OwnerClient::application_status(std::string target){require_id(target);return call("app-status",{{"target_id",Json{target}}});}
Json OwnerClient::database_status(std::string target){require_id(target);return call("db-status",{{"target_id",Json{target}}});}
Json OwnerClient::preview(Lane lane,std::string operation,std::string target,Object fields){
    require_id(operation);if(lane==Lane::promotion){if(!level0::promotion_target(target))deny();}else require_id(target);
    if(pending_blocks_new())deny();
    pending_.reset();
    fields.emplace("operation_id",Json{operation});fields.emplace(lane==Lane::promotion?"target":"target_id",Json{target});
    auto body=call(lane_name(lane)+"-preview",fields);
    auto digest=string_field(body,"digest"),state=string_field(body,"state");
    auto& obj=body.as<Object>();
    if(string_field(body,"operation_id")!=operation||string_field(body,"target_id")!=target||
        string_field(body,"client")!="windows"||string_field(body,"org_id")!=scope_.org||string_field(body,"event_id")!=scope_.event||
        string_field(body,"device_id")!=scope_.device||!hash256(digest)||state!="previewed"||obj.at("expires_at_epoch").as<std::int64_t>()<=now())deny();
    if(lane==Lane::server&&obj.at("action").as<std::string>()!=fields.at("action").as<std::string>())deny();
    if(lane==Lane::application&&(obj.at("candidate_sha256").as<std::string>()!=fields.at("candidate_sha256").as<std::string>()||obj.at("candidate").as<Object>().at("sha256").as<std::string>()!=fields.at("candidate_sha256").as<std::string>()))deny();
    if(lane==Lane::database){auto& plan=obj.at("plan").as<Object>();if(plan.at("kind").as<std::string>()!=fields.at("kind").as<std::string>()||encode_json(plan.at("snapshot_id"))!=encode_json(fields.at("snapshot_id")))deny();}
    auto generation=lane==Lane::server?obj.at("before_generation").as<std::int64_t>():-1;
    if(lane==Lane::server&&generation<0)deny();
    auto actor=string_field(body,"actor_id");require_id(actor);
    std::string reviewed;
    if(lane==Lane::device_admin||lane==Lane::promotion){
        if(!level0_report_)deny();
        auto expected=lane==Lane::device_admin?*level0_report_:level0::promotion_before_vector(*level0_report_);
        if(encode_json(obj.at("before"))!=encode_json(expected))deny();
        auto wanted=lane==Lane::device_admin?fields.at("action").as<std::string>():fields.at("direction").as<std::string>();
        for(auto& choice:level0_options_)if(choice.target==target&&choice.action==wanted){
            reviewed=lane==Lane::device_admin?level0::review_device(obj.at("plan"),choice):level0::review_promotion(obj.at("plan"),choice);break;
        }
        level0_options_.clear();level0_report_.reset();options_until_={};if(reviewed.empty())deny();
    }
    auto action=!reviewed.empty()?reviewed:lane==Lane::server?obj.at("action").as<std::string>():lane==Lane::application?"Update "+obj.at("candidate_sha256").as<std::string>():
        "Database "+obj.at("plan").as<Object>().at("kind").as<std::string>()+" snapshot "+encode_json(obj.at("plan").as<Object>().at("snapshot_id"));
    auto summary="Test operation: "+action+"\nTarget: "+target+"\nOperation: "+operation+"\nDigest: "+digest+
        "\nPreview expiry: "+std::to_string(obj.at("expires_at_epoch").as<std::int64_t>())+
        (generation>=0?"\nObserved generation: "+std::to_string(generation):"");
    pending_=Pending{lane,operation,target,digest,state,actor,summary,generation};
    return body;
}
Json OwnerClient::server_preview(std::string op,std::string target,std::string action){
    if(action!="start"&&action!="stop"&&action!="restart")deny();
    return preview(Lane::server,op,target,{{"action",Json{action}}});
}
Json OwnerClient::application_preview(std::string op,std::string target,std::string sha){
    if(!hash256(sha))deny();
    return preview(Lane::application,op,target,{{"candidate_sha256",Json{sha}}});
}
Json OwnerClient::database_preview(std::string op,std::string target,std::string kind,std::optional<std::string> snapshot){
    if(kind=="backup"||kind=="create"||kind=="update"){if(snapshot)deny();}else if(kind=="restore"||kind=="migrate"||kind=="reset"||kind=="delete"){if(!snapshot||!uuid(*snapshot))deny();}else deny();
    return preview(Lane::database,op,target,{{"kind",Json{kind}},{"snapshot_id",snapshot?Json{*snapshot}:Json{nullptr}}});
}
level0::Listing OwnerClient::device_admin_list(){
    level0_options_.clear();level0_report_.reset();options_until_={};
    if(!transport_.bound_level0())deny();
    auto report=call("device-admin-list",{});
    auto out=level0::devices(report,scope_.device);
    level0_report_=std::move(report);level0_options_=out.options;options_until_=std::chrono::steady_clock::now()+std::chrono::seconds(30);return out;
}
level0::Listing OwnerClient::promotion_list(){
    level0_options_.clear();level0_report_.reset();options_until_={};
    if(!transport_.bound_level0())deny();
    auto report=call("promotion-list",{});
    auto out=level0::promotions(report);
    level0_report_=std::move(report);level0_options_=out.options;options_until_=std::chrono::steady_clock::now()+std::chrono::seconds(30);return out;
}
Json OwnerClient::level0_preview(std::string op,std::string action,std::string target){
    if(!transport_.bound_level0()||!journal_required_||!journal_ready_||std::chrono::steady_clock::now()>=options_until_)deny();
    const bool device=action=="add"||action=="remove";
    if(!device&&action!="promote"&&action!="rollback")deny();
    if(pending_blocks_new())deny();
    std::optional<level0::Selection> selected;
    for(auto& row:level0_options_)if(row.action==action&&row.target==target)selected=row;
    if(!selected||!level0_report_)deny();
    auto selected_report=*level0_report_;
    // Consume the original selection before I/O. A changed/unavailable listing
    // requires a new explicit selection, never silently upgrades the plan.
    auto deadline=options_until_;level0_options_.clear();level0_report_.reset();options_until_={};pending_.reset();
    auto fresh_report=call(device?"device-admin-list":"promotion-list",{});
    auto fresh=device?level0::devices(fresh_report,scope_.device):level0::promotions(fresh_report);
    if(encode_json(fresh_report)!=encode_json(selected_report))deny();
    bool exact=false;
    for(auto& row:fresh.options)if(row.action==action&&row.target==target&&
        encode_json(row.expected)==encode_json(selected->expected))exact=true;
    if(!exact||std::chrono::steady_clock::now()>=deadline)deny();
    level0_options_.push_back(*selected);level0_report_=std::move(fresh_report);
    try{return preview(device?Lane::device_admin:Lane::promotion,op,target,{{device?"action":"direction",Json{action}}});}
    catch(...){level0_options_.clear();level0_report_.reset();options_until_={};throw;}
}
Json OwnerClient::bench_check_review(std::string request){
    require_id(request);
    if(!active()||!transport_.bound_bench_check()||!journal_required_||!journal_ready_||!journal_)deny();
    const bool same=bench_check_pending()&&pending_->operation==request;
    if(pending_blocks_new()&&!same)deny();
    auto value=call("bench-check-review",{{"request_id",Json{request}}});
    auto r=bench_check::validate(value,scope_,request);
    if(same&&(r.digest!=pending_->digest||r.actor!=pending_->actor||r.summary!=pending_->summary))deny();
    if(!same&&r.state!="previewed")deny(); // No unreviewed terminal ID.
    if(same&&pending_->state=="completed"&&r.state!="completed")deny();
    const auto clock=now();
    if(r.state=="previewed"&&(r.expires<=clock||(!same&&(r.expires>expiry_||r.expires>clock+60))))deny();
    auto state=r.state=="completed"?"completed":(r.state=="unknown"||r.state=="executing"||(same&&(pending_->state=="uncertain"||pending_->state=="unknown")))?"uncertain":"previewed";
    auto reviewed=Pending{Lane::bench_check,request,"test-bench",r.digest,state,r.actor,r.summary,-1};
    if(state!=std::string("previewed"))try{journal_->save(reviewed);}catch(...){journal_ready_=false;throw;}
    pending_=std::move(reviewed);
    return value;
}
Json OwnerClient::bench_check_queue(){
    if(!active()||!transport_.bound_bench_check()||!journal_required_||!journal_ready_||!journal_||!bench_check_pending())deny();
    auto& p=*pending_;
    if(p.state!="previewed"&&p.state!="uncertain"&&p.state!="unknown"&&p.state!="completed")deny();
    if(transport_.registered_mode()){if(!transport_.registered_fresh_check())deny();}
    else step_up();
    if(p.state=="previewed"){
        // An untouched preview is read-only. Recheck the same exact reviewed
        // record and deadline before retaining uncertainty or issuing a POST.
        auto current=bench_check::validate(call("bench-check-review",{{"request_id",Json{p.operation}}}),scope_,p.operation);
        if(current.state!="previewed"||current.actor!=p.actor||current.digest!=p.digest||current.summary!=p.summary||current.expires<=now())deny();
    }
    if(transport_.registered_mode()&&!transport_.registered_fresh_check())deny();
    const bool terminal=p.state=="completed";
    if(!terminal){p.state="uncertain";try{journal_->save(p);}catch(...){journal_ready_=false;throw;}}
    auto value=call("bench-check-queue",{{"request_id",Json{p.operation}},{"review_digest",Json{p.digest}}});
    auto r=bench_check::validate(value,scope_,p.operation);
    if(r.actor!=p.actor||r.digest!=p.digest||r.summary!=p.summary||(r.state!="completed"&&r.state!="unknown"&&r.state!="executing"))deny();
    if(terminal){if(r.state!="completed")deny();return value;} // Known completion never downgraded by replay.
    auto result=p;result.state=r.state=="completed"?"completed":"uncertain";
    try{journal_->save(result);}catch(...){journal_ready_=false;throw;}
    p.state=result.state;return value;
}
Json OwnerClient::transition(std::string_view command){
    if(!active()||!pending_||!recovery_available())deny();
    auto& p=*pending_;
    if(p.lane==Lane::bench_check)deny();
    if((p.lane==Lane::device_admin||p.lane==Lane::promotion)&&!transport_.bound_level0())deny();
    if(command=="approve"&&p.state!="previewed"&&p.state!="approval-uncertain")deny();
    if(command=="execute"&&p.state!="approved"&&p.state!="uncertain"&&p.state!="completed"&&p.state!="failed"&&p.state!="unknown")deny();
    const auto uncertain=command=="execute"?"uncertain":"approval-uncertain";
    if(journal_required_){p.state=uncertain;try{journal_->save(p);}catch(...){journal_ready_=false;throw;}}
    try{
        auto body=call(lane_name(p.lane)+"-"+std::string(command),{{"operation_id",Json{p.operation}},{"digest",Json{p.digest}}});
        auto state=string_field(body,"state");
        if(string_field(body,"operation_id")!=p.operation||string_field(body,"target_id")!=p.target||string_field(body,"digest")!=p.digest||string_field(body,"actor_id")!=p.actor||
            string_field(body,"client")!="windows"||string_field(body,"device_id")!=scope_.device||string_field(body,"org_id")!=scope_.org||
            string_field(body,"event_id")!=scope_.event)deny();
        if(command=="approve"?state!="approved":(state!="completed"&&state!="failed"&&state!="unknown"))deny();
        if(p.lane==Lane::server){const auto& fields=body.as<Object>();if(fields.at("before_generation").as<std::int64_t>()!=p.before_generation)deny();
            if(command=="execute"&&state!="unknown"&&fields.at("after_generation").as<std::int64_t>()<p.before_generation)deny();}
        if(journal_required_){auto result=p;result.state=state;try{journal_->save(result);}catch(...){journal_ready_=false;throw;}}
        p.state=state;return body;
    }catch(...){p.state=command=="execute"?"uncertain":"approval-uncertain";throw;}
}
Json OwnerClient::approve(){return transition("approve");}
Json OwnerClient::execute(){return transition("execute");}
}
