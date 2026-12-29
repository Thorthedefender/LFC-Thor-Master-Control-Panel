#include "update_status.hpp"
#include "client.hpp"
#include <initializer_list>
#include <regex>
#include <stdexcept>
namespace lfc::owner {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Update status invalid");}
void keys(const Object& row,std::initializer_list<const char*> names){
    if(row.size()!=names.size())deny();
    for(auto name:names)if(!row.contains(name))deny();
}
const std::string& text(const Object& row,const char* key){return row.at(key).as<std::string>();}
std::int64_t number(const Object& row,const char* key){return row.at(key).as<std::int64_t>();}
bool null(const Object& row,const char* key){return std::holds_alternative<std::nullptr_t>(row.at(key).value);}
bool one_of(std::string_view value,std::initializer_list<std::string_view> options){
    for(auto option:options)if(value==option)return true;
    return false;
}
std::int64_t release(const Object& row,const char* key,std::string& out){
    if(null(row,key)){out+=std::string(key)+": none\n";return 0;}
    const auto& release=row.at(key).as<Object>();keys(release,{"sequence","release_id","components"});
    auto seq=number(release,"sequence");if(seq<1||seq>2147483647||!uuid(text(release,"release_id")))deny();
    const auto& components=release.at("components").as<Object>();
    keys(components,{"foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared","staff-service","registration-service","website-service","owner-service","staff-windows","attendee-staff-android","owner-windows","owner-android"});
    static const std::regex version(R"(0\.1\.0-dev\.(0|[1-9][0-9]{0,5}))");
    out+=std::string(key)=="current"?"Committed sequence ":"Pending sequence ";
    out+=std::to_string(seq)+"\n";
    for(const auto& [lane,value]:components){
        const auto& v=value.as<std::string>();if(!std::regex_match(v,version))deny();
        out+="  "+lane+": "+v+"\n";
    }
    return seq;
}
}
std::string update_status_text(const Json& value,std::string_view org,std::string_view event,std::int64_t now){
    const auto& envelope=value.as<Object>();keys(envelope,{"contract_version","profile","org_id","event_id","sampled_at_epoch","update"});
    auto sample=number(envelope,"sampled_at_epoch");
    if(text(envelope,"contract_version")!="1.0.0"||text(envelope,"profile")!="test"||text(envelope,"org_id")!=org||text(envelope,"event_id")!=event||sample<now-30||sample>now+5)deny();
    const auto& row=envelope.at("update").as<Object>();
    keys(row,{"schema_version","profile","status","channel","host_platform","current","pending","highwater","blocked","journal_result","live_health_verified"});
    if(number(row,"schema_version")!=1||text(row,"profile")!="test"||row.at("live_health_verified").as<bool>())deny();
    auto status=text(row,"status");
    std::string result="Host updater | test only | read-only\n";
    if(sample<=now)result+="Observation age: "+std::to_string(now-sample)+" s\n";
    else result+="Observation clock offset: +"+std::to_string(sample-now)+" s (within timestamp tolerance)\n";
    if(status!="available"){
        if(!one_of(status,{"busy","unavailable"}))deny();
        for(auto key:{"channel","host_platform","current","pending","highwater","blocked","journal_result"})if(!null(row,key))deny();
        result+="Status: "+status+"\n";
        result+=status=="busy"?"Host observation temporarily busy.\n":"Host observation unavailable.\n";
        return result+"No cached release shown.\nLive health: not independently verified. No installation action.";
    }
    auto journal=text(row,"journal_result"),channel=text(row,"channel"),host=text(row,"host_platform");
    auto high=number(row,"highwater");bool blocked=row.at("blocked").as<bool>();
    if(!one_of(channel,{"development-test","bench-fixture-test"})||!one_of(host,{"linux-x86_64-cpython312","linux-armv7-cpython312","linux-aarch64-cpython312","linux-armv7-cpython313"})||
       !one_of(journal,{"not-started","activating","activated","rollback-verified","manual-recovery-required"})||high<0||high>2147483647)deny();
    result+="Status: available\nChannel: "+channel+"\nHost: "+host+"\nJournal: "+journal+"\nHighwater: "+std::to_string(high)+"\n";
    auto current=release(row,"current",result),pending=release(row,"pending",result);
    if(current>high||(pending&&(pending!=high||pending<=current))||(pending!=0)!=(journal=="activating")||
       blocked!=(journal=="manual-recovery-required")||(journal=="not-started"&&(high||current))||(journal=="activated"&&(!current||current!=high)))deny();
    result+=blocked?"Manual recovery required.\n":"Manual recovery gate: clear.\n";
    if(current&&high>current&&!pending)
        result+="Highwater ahead of committed sequence; no newer committed release shown.\n";
    return result+"Live health: not independently verified.\nCommitted is not live service health. No installation action.";
}
}
