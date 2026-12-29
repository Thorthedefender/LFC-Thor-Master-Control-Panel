#include "report_view.hpp"
#include "client.hpp"
#include <chrono>
#include <regex>
#include <stdexcept>
#include <vector>
namespace lfc::owner {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Invalid TEST outcome report");}
void keys(const Object& row,std::initializer_list<const char*> fields){
    if(row.size()!=fields.size())deny();
    for(auto k:fields)if(!row.contains(k))deny();
}
const std::string& text(const Object& o,const char* k){return o.at(k).as<std::string>();}
struct Outcome{std::string_view component,result,code,recovery;};
constexpr Outcome outcomes[]={
    {"connected-readiness","account-probe-denied","CONNECTED_ACCOUNT_PROBE_DENIED","gate-denied"},
    {"connected-readiness","account-probe-timeout","CONNECTED_ACCOUNT_PROBE_TIMEOUT","gate-denied"},
    {"connected-readiness","backup-preflight-denied","CONNECTED_BACKUP_PREFLIGHT_DENIED","gate-denied"},
    {"connected-readiness","cohort-denied","CONNECTED_COHORT_DENIED","gate-denied"},
    {"connected-readiness","continuity-denied","CONNECTED_CONTINUITY_DENIED","gate-denied"},
    {"connected-readiness","diagnostic-activation-denied","CONNECTED_DIAGNOSTIC_ACTIVATION_DENIED","gate-denied"},
    {"connected-readiness","diagnostic-health-denied","CONNECTED_DIAGNOSTIC_HEALTH_DENIED","gate-denied"},
    {"connected-readiness","owner-service-doctor-denied","CONNECTED_OWNER_SERVICE_DOCTOR_DENIED","gate-denied"},
    {"connected-readiness","owner-service-endpoint-denied","CONNECTED_OWNER_SERVICE_ENDPOINT_DENIED","gate-denied"},
    {"connected-readiness","owner-service-process-denied","CONNECTED_OWNER_SERVICE_PROCESS_DENIED","gate-denied"},
    {"connected-readiness","owner-service-startup-denied","CONNECTED_OWNER_SERVICE_STARTUP_DENIED","gate-denied"},
    {"connected-readiness","registration-service-doctor-denied","CONNECTED_REGISTRATION_SERVICE_DOCTOR_DENIED","gate-denied"},
    {"connected-readiness","registration-service-endpoint-denied","CONNECTED_REGISTRATION_SERVICE_ENDPOINT_DENIED","gate-denied"},
    {"connected-readiness","registration-service-process-denied","CONNECTED_REGISTRATION_SERVICE_PROCESS_DENIED","gate-denied"},
    {"connected-readiness","registration-service-startup-denied","CONNECTED_REGISTRATION_SERVICE_STARTUP_DENIED","gate-denied"},
    {"connected-readiness","staff-service-doctor-denied","CONNECTED_STAFF_SERVICE_DOCTOR_DENIED","gate-denied"},
    {"connected-readiness","staff-service-endpoint-denied","CONNECTED_STAFF_SERVICE_ENDPOINT_DENIED","gate-denied"},
    {"connected-readiness","staff-service-process-denied","CONNECTED_STAFF_SERVICE_PROCESS_DENIED","gate-denied"},
    {"connected-readiness","staff-service-startup-denied","CONNECTED_STAFF_SERVICE_STARTUP_DENIED","gate-denied"},
    {"connected-readiness","test-rehearsal-health-failure","TEST_REHEARSAL_HEALTH_FAILURE","gate-denied"},
    {"connected-readiness","website-service-doctor-denied","CONNECTED_WEBSITE_SERVICE_DOCTOR_DENIED","gate-denied"},
    {"connected-readiness","website-service-endpoint-denied","CONNECTED_WEBSITE_SERVICE_ENDPOINT_DENIED","gate-denied"},
    {"connected-readiness","website-service-process-denied","CONNECTED_WEBSITE_SERVICE_PROCESS_DENIED","gate-denied"},
    {"connected-readiness","website-service-startup-denied","CONNECTED_WEBSITE_SERVICE_STARTUP_DENIED","gate-denied"},
    {"github-cache","busy","CACHE_BUSY","retry-later"},
    {"github-cache","ci-denied","CACHE_CI_DENIED","stage-only"},
    {"github-cache","current","CACHE_CURRENT","no-change"},
    {"github-cache","source-unavailable","CACHE_SOURCE_UNAVAILABLE","prior-stage-retained"},
    {"github-cache","staged","CACHE_STAGED","stage-only"},
    {"github-cache","verify-denied","CACHE_VERIFY_DENIED","prior-stage-retained"},
    {"host-updater","activated","UPDATE_ACTIVATED","health-checked"},
    {"host-updater","activation-error","UPDATE_ACTIVATION_ERROR","review-required"},
    {"host-updater","busy","UPDATE_BUSY","retry-later"},
    {"host-updater","current","UPDATE_CURRENT","no-change"},
    {"host-updater","manual-recovery-required","UPDATE_MANUAL_RECOVERY_REQUIRED","manual-recovery-required"},
    {"host-updater","preflight-denied","UPDATE_PREFLIGHT_DENIED","prior-release-retained"},
    {"host-updater","replay-denied","UPDATE_REPLAY_DENIED","prior-release-retained"},
    {"host-updater","rollback-verified","UPDATE_ROLLBACK_VERIFIED","known-good-restored"},
};
bool valid_outcome(const Object& row){
    for(const auto& v:outcomes)if(text(row,"component")==v.component&&text(row,"result")==v.result&&
        text(row,"code")==v.code&&text(row,"recovery")==v.recovery)return true;
    return false;
}
std::int64_t utc(const std::string& s){
    static const std::regex pattern("[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}\\.[0-9]{6}Z");
    if(!std::regex_match(s,pattern))deny();
    using namespace std::chrono;
    auto n=[&](size_t p,size_t count){return std::stoi(s.substr(p,count));};
    auto ymd=year(n(0,4))/month(unsigned(n(5,2)))/day(unsigned(n(8,2)));
    int h=n(11,2),m=n(14,2),sec=n(17,2);
    if(n(0,4)<1||!ymd.ok()||h>23||m>59||sec>59)deny();
    return duration_cast<seconds>(sys_days(ymd).time_since_epoch()).count()+h*3600+m*60+sec;
}
}
std::string registered_reports_text(const Json& value,std::string_view event,std::int64_t now){
    const auto& outer=value.as<Object>();keys(outer,{"target_id","reports"});
    if(!uuid(event)||text(outer,"target_id")!=event)deny();
    const auto& report=outer.at("reports").as<Object>();
    keys(report,{"schema_version","profile","status","observed_at","rows","live_health_verified","operations_enabled"});
    auto stamp=report.at("observed_at").as<std::int64_t>();
    if(report.at("schema_version").as<std::int64_t>()!=1||text(report,"profile")!="test"||stamp<now-30||stamp>now+5||
       report.at("live_health_verified").as<bool>()||report.at("operations_enabled").as<bool>())deny();
    auto status=text(report,"status");const auto& rows=report.at("rows").as<Array>();
    if(rows.size()>20||(status!="available"&&status!="busy"&&status!="unavailable")||(status!="available"&&!rows.empty()))deny();
    std::string out="Recent TEST update outcomes | READ ONLY\nLocal redacted reports; not live health or CI proof.\nStatus: "+status+"\n";
    if(stamp<=now)out+="Observation age: "+std::to_string(now-stamp)+" s\n";
    else out+="Observation clock offset: +"+std::to_string(stamp-now)+" s (within timestamp tolerance)\n";
    if(status=="busy")return out+"Report writer or updater is busy. Refresh later. No cached history.\n";
    if(status=="unavailable")return out+"Verified report snapshot unavailable. No cached history.\n";
    out+="Returned reports: "+std::to_string(rows.size())+" of at most 20; not complete history.\n";
    if(rows.empty())return out+"No release reports in this returned window.\n";
    std::string prior;std::vector<std::string> lines;
    for(const auto& raw:rows){
        const auto& row=raw.as<Object>();keys(row,{"occurred_at_utc","component","result","code","recovery","release_sequence"});
        const auto& t=text(row,"occurred_at_utc");if(t<prior||utc(t)>stamp+5||!valid_outcome(row))deny();prior=t;
        std::string line=t.substr(0,26)+" UTC | "+text(row,"code");
        auto& seq=row.at("release_sequence").value;
        if(!std::holds_alternative<std::nullptr_t>(seq)){auto n=row.at("release_sequence").as<std::int64_t>();if(n<1||n>2147483647)deny();line+=" | sequence "+std::to_string(n);}
        line+="\n"+text(row,"recovery")+"\n";lines.push_back(line);
    }
    for(auto i=lines.rbegin();i!=lines.rend();++i)out+="\n"+*i;
    return out;
}
}
