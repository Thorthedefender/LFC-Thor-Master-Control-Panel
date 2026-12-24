#include "host_sample.hpp"
#include "client.hpp"
#include <initializer_list>
#include <stdexcept>
#include <sstream>
#include <iomanip>
namespace lfc::owner {
namespace {
[[noreturn]] void denied(){throw std::invalid_argument("Invalid server diagnostics");}
void keys(const Object& row,std::initializer_list<const char*> fields){
    if(row.size()!=fields.size())denied();
    for(auto key:fields)if(!row.contains(key))denied();
}
const std::string& text(const Object& row,const char* key){return row.at(key).as<std::string>();}
std::int64_t number(const Object& row,const char* key,std::int64_t min=0,std::int64_t max=9007199254740991LL){
    auto n=row.at(key).as<std::int64_t>();if(n<min||n>max)denied();return n;
}
bool one(std::string_view value,std::initializer_list<std::string_view> choices){for(auto s:choices)if(s==value)return true;return false;}
std::string decimal(std::int64_t value){std::ostringstream out;out<<value/1000<<'.'<<std::setfill('0')<<std::setw(3)<<value%1000;return out.str();}
std::string duration(std::int64_t s){return std::to_string(s/86400)+"d "+std::to_string((s%86400)/3600)+"h "+std::to_string((s%3600)/60)+"m";}
void append_metrics(std::string& out,const Json& raw,std::string_view org,std::string_view event,std::int64_t now){
    const auto& sample=raw.as<Object>();keys(sample,{"contract_version","profile","org_id","event_id","sampled_at_epoch","status","metrics"});
    auto sampled=number(sample,"sampled_at_epoch",1);if(text(sample,"contract_version")!="1.0.0"||text(sample,"profile")!="test"||text(sample,"org_id")!=org||text(sample,"event_id")!=event||sampled<now-30||sampled>now+5)denied();
    out+="\nOS-visible test host resources | READ ONLY\n";
    auto availability=text(sample,"status");
    if(availability=="unavailable"){if(!std::holds_alternative<std::nullptr_t>(sample.at("metrics").value))denied();out+="Unavailable; no cached measurement.\n";}
    else if(availability=="ready"){
        const auto& m=sample.at("metrics").as<Object>();keys(m,{"architecture","logical_cpus","memory_total_kib","memory_available_kib","fixture_disk_total_bytes","fixture_disk_free_bytes","os_uptime_seconds","load_1_milli","load_5_milli","load_15_milli"});
        auto arch=text(m,"architecture");if(!one(arch,{"armv7l","aarch64","x86_64"}))denied();
        auto cpu=number(m,"logical_cpus",1,4096),mem=number(m,"memory_total_kib",1),available=number(m,"memory_available_kib",0,mem),disk=number(m,"fixture_disk_total_bytes",1),free=number(m,"fixture_disk_free_bytes",0,disk);
        out+="Architecture: "+arch+"\nLogical CPUs reported: "+std::to_string(cpu)+"\nOS-visible memory available / total: "+std::to_string(available/1024)+" / "+std::to_string(mem/1024)+" MiB\n";
        out+="Fixture filesystem free / total: "+std::to_string(free/1048576)+" / "+std::to_string(disk/1048576)+" MiB\n";
        out+="OS uptime: "+duration(number(m,"os_uptime_seconds"))+"\nLoad average (1/5/15 min, not CPU %): "+decimal(number(m,"load_1_milli",0,1000000000))+" / "+decimal(number(m,"load_5_milli",0,1000000000))+" / "+decimal(number(m,"load_15_milli",0,1000000000))+"\n";
        out+="OS-visible totals may differ from dedicated allocation. No change to host or service.\n";
    }else denied();
}

}
std::string server_diagnostics_text(const Json& value,std::string_view org,std::string_view event,std::string_view target,std::int64_t now){
    const auto& row=value.as<Object>();keys(row,{"target_id","worker_status","uptime_seconds","maintenance_status","configuration","events","host_sample"});
    auto status=text(row,"worker_status"),maintenance=text(row,"maintenance_status");
    if(!uuid(org)||!uuid(event)||!uuid(target)||text(row,"target_id")!=target||!one(status,{"running","stopped","unhealthy"})||
       maintenance!=(status=="running"?"not-in-maintenance":status=="stopped"?"stopped":"unknown"))denied();
    const auto& config=row.at("configuration").as<Object>();keys(config,{"heartbeat_interval_ms","health_timeout_ms"});
    auto interval=number(config,"heartbeat_interval_ms",50,500),timeout=number(config,"health_timeout_ms",500,5000);if(timeout<interval*4)denied();
    std::string out="Registered synthetic server | TEST ONLY\nWorker: "+status+"\nWorker uptime: "+duration(number(row,"uptime_seconds"))+"\nMaintenance: "+maintenance+"\nHeartbeat / timeout: "+std::to_string(interval)+" / "+std::to_string(timeout)+" ms\n";
    append_metrics(out,row.at("host_sample"),org,event,now);
    const auto& events=row.at("events").as<Array>();if(events.size()>25)denied();out+="\nRecent registered worker operations\n";
    if(events.empty())out+="No events.\n";
    for(auto& raw:events){const auto& e=raw.as<Object>();keys(e,{"state","at_epoch"});auto state=text(e,"state");if(!one(state,{"previewed","approved","executing","completed","failed","unknown"}))denied();auto stamp=number(e,"at_epoch",1,now+5);out+=state+" / "+std::to_string(now<stamp?0:now-stamp)+" seconds ago\n";}
    return out;
}
std::string registered_host_diagnostics_text(const Json& value,std::string_view org,std::string_view event,std::int64_t now){
    const auto& row=value.as<Object>();keys(row,{"target_id","host_sample","worker_health_verified"});
    if(!uuid(org)||!uuid(event)||text(row,"target_id")!=event||row.at("worker_health_verified").as<bool>())denied();
    std::string out="Approved registered TEST bench | READ ONLY\nWorker health not verified; no control authority.\n";
    append_metrics(out,row.at("host_sample"),org,event,now);
    return out;
}

}
