#include "bench_check.hpp"
#include "client.hpp"
#include <set>
#include <stdexcept>
namespace lfc::owner::bench_check {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Invalid bound bench check response");}
void exact(const Object& o,std::initializer_list<const char*> keys){if(o.size()!=keys.size())deny();for(auto k:keys)if(!o.contains(k))deny();}
std::string str(const Object& o,const char* k){return o.at(k).as<std::string>();}
std::int64_t num(const Object& o,const char* k){auto v=o.at(k).as<std::int64_t>();if(v<0||v>9007199254740991LL)deny();return v;}
bool nil(const Json& j){return std::holds_alternative<std::nullptr_t>(j.value);}
}
Review validate(const Json& body,const Scope& scope,std::string_view request){
    const auto& o=body.as<Object>();
    exact(o,{"request_id","actor_id","client","device_id","org_id","event_id","review_digest","expires_at_epoch","review","state","receipt","activation_authorized","actions_dispatch_authorized"});
    Review r{str(o,"request_id"),str(o,"actor_id"),str(o,"review_digest"),{},str(o,"state"),{},num(o,"expires_at_epoch")};
    if(!uuid(r.request)||r.request!=request||!uuid(r.actor)||!hash256(r.digest)||!r.expires||
       str(o,"client")!="windows"||str(o,"device_id")!=scope.device||str(o,"org_id")!=scope.org||str(o,"event_id")!=scope.event||
       o.at("activation_authorized").as<bool>()||o.at("actions_dispatch_authorized").as<bool>())deny();
    const auto& v=o.at("review").as<Object>();exact(v,{"manifest_sha256","sequence","release_id"});
    auto hash=str(v,"manifest_sha256"),release=str(v,"release_id");auto seq=num(v,"sequence");
    if(!hash256(hash)||!uuid(release)||seq<1||seq>2147483647)deny();
    r.summary="TEST BENCH ONLY: request earlier ordinary approved-CI check. No activation or Actions dispatch authorized.\nCommitted release: "+release+
        "\nManifest SHA256: "+hash+"\nSequence: "+std::to_string(seq)+"\nTarget: test-bench\nOperation: "+r.request+
        "\nDigest: "+r.digest+"\nReview expiry (UTC epoch): "+std::to_string(r.expires);
    if(r.state=="completed"){
        const auto& receipt=o.at("receipt").as<Object>();exact(receipt,{"request_id","manifest_sha256","queued_at","expires_at","claimed_at","status","result"});
        if(str(receipt,"request_id")!=r.request||str(receipt,"manifest_sha256")!=hash)deny();
        auto queued=num(receipt,"queued_at"),expiry=num(receipt,"expires_at");if(expiry<=queued||expiry-queued!=1800)deny();
        r.receipt_status=str(receipt,"status");static const std::set<std::string> statuses={"queued","processing","processed","expired","stale","abandoned"};
        if(!statuses.contains(r.receipt_status))deny();
        bool claim=r.receipt_status=="processing"||r.receipt_status=="processed"||r.receipt_status=="abandoned";
        if(claim){auto claimed=num(receipt,"claimed_at");if(claimed<queued||claimed>=expiry)deny();}
        else if(!nil(receipt.at("claimed_at")))deny();
        if(r.receipt_status=="processed"){
            static const std::set<std::string> results={"activated","current","rollback-verified","manual-recovery-required","activation-error","stage-denied","ci-denied","preflight-denied","replay-denied","source-unavailable","verify-denied","busy"};
            if(!results.contains(str(receipt,"result")))deny();
        }else if(!nil(receipt.at("result")))deny();
    }else{
        if(r.state!="previewed"&&r.state!="unknown"&&r.state!="executing")deny();
        if(!nil(o.at("receipt")))deny();
    }
    return r;
}
}
