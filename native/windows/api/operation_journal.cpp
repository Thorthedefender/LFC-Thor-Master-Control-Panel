#include "operation_journal.hpp"
#include <stdexcept>
namespace lfc::owner {
namespace {
[[noreturn]] void invalid(){throw std::invalid_argument("Invalid owner recovery record");}
std::string lane(Lane value){switch(value){case Lane::server:return "server";case Lane::application:return "app";case Lane::database:return "db";case Lane::device_admin:return "device-admin";case Lane::promotion:return "promotion";case Lane::bench_check:return "bench-check";}invalid();}
Lane parse_lane(std::string_view value){if(value=="server")return Lane::server;if(value=="app")return Lane::application;if(value=="db")return Lane::database;if(value=="device-admin")return Lane::device_admin;if(value=="promotion")return Lane::promotion;if(value=="bench-check")return Lane::bench_check;invalid();}
void validate(const Pending& p){
    if(!uuid(p.operation)||(p.lane==Lane::bench_check?p.target!="test-bench":p.lane==Lane::promotion?!level0::promotion_target(p.target):!uuid(p.target))||!hash256(p.digest)||!uuid(p.actor)||p.summary.empty()||p.summary.size()>768||
        (p.lane==Lane::server?p.before_generation<0:p.before_generation!=-1))invalid();
    if(p.lane==Lane::bench_check&&((p.state!="uncertain"&&p.state!="completed"&&p.state!="unknown")||p.summary.find("Operation: "+p.operation)==std::string::npos||p.summary.find("Digest: "+p.digest)==std::string::npos||p.summary.find("Target: test-bench")==std::string::npos))invalid();
    if(p.state!="approval-uncertain"&&p.state!="approved"&&p.state!="uncertain"&&p.state!="completed"&&p.state!="failed"&&p.state!="unknown")invalid();
}
}
std::string encode_record(const Pending& p,const Scope& s,std::string_view trust){
    validate(p);
    if(!uuid(s.org)||!uuid(s.event)||!uuid(s.device)||trust.empty()||trust.size()>256)invalid();
    return encode_json(Json{Object{{"schema",Json{std::int64_t(1)}},{"org",Json{s.org}},{"event",Json{s.event}},{"device",Json{s.device}},
        {"trust",Json{std::string(trust)}},{"lane",Json{lane(p.lane)}},{"operation",Json{p.operation}},{"target",Json{p.target}},
        {"digest",Json{p.digest}},{"state",Json{p.state}},{"actor",Json{p.actor}},{"summary",Json{p.summary}},{"generation",Json{p.before_generation}}}});
}
Pending decode_record(std::string_view bytes,const Scope& s,std::string_view trust){
    if(bytes.empty()||bytes.size()>2300)invalid();
    auto root=parse_json(bytes);auto& o=root.as<Object>();
    auto get=[&](const char* name){return o.at(name).as<std::string>();};
    if(o.size()!=13||o.at("schema").as<std::int64_t>()!=1||get("org")!=s.org||get("event")!=s.event||get("device")!=s.device||get("trust")!=trust)invalid();
    Pending p{parse_lane(get("lane")),get("operation"),get("target"),get("digest"),get("state"),get("actor"),get("summary"),o.at("generation").as<std::int64_t>()};
    validate(p);return p;
}
}
