#include "presentation.hpp"
#include "client.hpp"
#include <algorithm>
#include <chrono>
#include <set>
#include <stdexcept>

namespace lfc::owner::presentation {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Invalid scoped test resource report");}
const Object& object(const Json& j){return j.as<Object>();}
void exact(const Object& o,std::initializer_list<const char*> keys){if(o.size()!=keys.size()||std::any_of(keys.begin(),keys.end(),[&](auto k){return !o.contains(k);}))deny();}
std::string text(const Object& o,const char* k,std::size_t max){
    auto s=o.at(k).as<std::string>();if(s.empty()||s.size()>max||std::any_of(s.begin(),s.end(),[](unsigned char c){return c<32||c==127;}))deny();return s;
}
std::int64_t number(const Object& o,const char* k,std::int64_t min,std::int64_t max){
    auto n=o.at(k).as<std::int64_t>();if(n<min||n>max)deny();return n;
}
std::string digest(const Object& o,const char* k){auto s=text(o,k,64);if(!hash256(s))deny();return s;}
std::string timestamp(const Object& o,const char* k){
    auto s=text(o,k,24);if(s.size()!=24||s[4]!='-'||s[7]!='-'||s[10]!='T'||s[13]!=':'||s[16]!=':'||s[19]!='.'||s[23]!='Z')deny();
    for(std::size_t i=0;i<s.size();++i)if(i!=4&&i!=7&&i!=10&&i!=13&&i!=16&&i!=19&&i!=23&&(s[i]<'0'||s[i]>'9'))deny();
    auto n=[&](std::size_t i,std::size_t count){unsigned value=0;while(count--)value=value*10+static_cast<unsigned>(s.at(i++)-'0');return value;};
    using namespace std::chrono;
    if(n(0,4)==0||!year_month_day{year{static_cast<int>(n(0,4))},month{n(5,2)},day{n(8,2)}}.ok()||n(11,2)>23||n(14,2)>59||n(17,2)>59)deny();
    return s;
}
struct Release{std::string sha,version;std::int64_t interval;};
Release release(const Json& j){
    const auto& o=object(j);exact(o,{"sha256","version","configuration"});
    auto version=text(o,"version",64);
    // Registered fixture releases use only these exact semantic test versions.
    if(version!="0.1.0-test"&&version!="0.2.0-test"&&version!="0.3.0-test")deny();
    auto& config=object(o.at("configuration"));exact(config,{"interval_ms"});
    return {digest(o,"sha256"),version,number(config,"interval_ms",50,500)};
}
std::string release_text(const Release& row){
    return row.version+" / heartbeat "+std::to_string(row.interval)+" ms\r\nSHA-256: "+row.sha+"\r\n";
}
struct Source{std::int64_t schema;std::string schema_hash,content_hash;};
Source source(const Json& j){
    auto& o=object(j);exact(o,{"schema_version","schema_sha256","content_sha256","integrity"});
    auto integrity=text(o,"integrity",20);auto n=number(o,"schema_version",0,2);
    auto schema=digest(o,"schema_sha256"),content=digest(o,"content_sha256");
    if(n==0 ? (integrity!="absent"||schema!="92030b642658ab120f1229b153591c4244a901a1a85b5631d70df0400cf99cdf"||content!=schema) : integrity!="verified")deny();
    return {n,schema,content};
}
std::string bytes(std::int64_t n){return std::to_string(n)+" bytes ("+std::to_string(n/1024)+" KiB)";}
}
ResourceView application(const Json& j){
    auto& o=object(j);exact(o,{"current","health","generation","candidates"});
    auto current=release(o.at("current"));auto health=text(o,"health",16);if(health!="running"&&health!="stopped"&&health!="unhealthy")deny();
    auto generation=number(o,"generation",0,9007199254740991LL);
    auto& entries=o.at("candidates").as<Array>();if(entries.size()>32)deny();
    ResourceView view{"Application control / SYNTHETIC TEST ONLY\r\nWorker health: "+health+"\r\nGeneration: "+std::to_string(generation)+"\r\n\r\nCURRENT VERIFIED ARTIFACT\r\n"+release_text(current)+"\r\nREGISTERED CANDIDATES\r\n",{}};
    std::set<std::string> seen{current.sha},versions{current.version};
    for(auto& entry:entries){
        auto row=release(entry);if(!seen.insert(row.sha).second||!versions.insert(row.version).second)deny();
        view.text+=release_text(row)+"\r\n";
        if(health=="running")view.choices.push_back({row.sha,row.version+" / "+std::to_string(row.interval)+" ms / "+row.sha.substr(0,12)});
    }
    if(entries.empty())view.text+="None registered.\r\n";
    if(health!="running")view.text+="Current worker is not ready; update choices disabled.\r\n";
    view.text+="Registered candidates are test artifacts, not approved installations. Preview is independently verified and does not activate.";
    return view;
}
ResourceView database(const Json& j){
    auto& o=object(j);exact(o,{"owner","engine","fixture","source","size_bytes","backups","restore_count"});
    if(text(o,"owner",64)!="LFC-Reg-System"||text(o,"engine",16)!="sqlite"||!o.at("fixture").as<bool>())deny();
    auto state=source(o.at("source"));auto size=number(o,"size_bytes",0,16*1024*1024),restores=number(o,"restore_count",0,16);if((state.schema==0)!=(size==0))deny();
    const auto& snapshots=o.at("backups").as<Array>();if(snapshots.size()>16)deny();
    ResourceView view{"Database control / SYNTHETIC TEST ONLY\r\nOwning service: LFC-Reg-System\r\nEngine: SQLite\r\nIntegrity: "+std::string(state.schema==0?"absent":"verified")+"\r\nSchema version: "+std::to_string(state.schema)+"\r\nSize: "+bytes(size)+"\r\nSchema SHA-256: "+state.schema_hash+"\r\nContent fingerprint: "+state.content_hash+"\r\nIsolated restores: "+std::to_string(restores)+"\r\n\r\nENCRYPTED BACKUPS ("+std::to_string(snapshots.size())+")\r\n",{}};
    std::set<std::string> seen;std::string newest;bool schema_match=false;
    for(auto& item:snapshots){
        auto& row=object(item);exact(row,{"snapshot_id","created_at","sha256","schema_version","schema_sha256","size_bytes"});
        auto id=text(row,"snapshot_id",36),created=timestamp(row,"created_at"),sha=digest(row,"sha256"),schema_sha=digest(row,"schema_sha256");
        auto schema=number(row,"schema_version",1,2),length=number(row,"size_bytes",1,16*1024*1024+33);
        if(!uuid(id)||!seen.insert(id).second)deny();
        if(schema==state.schema&&schema_sha==state.schema_hash)schema_match=true;
        newest=std::max(newest,created);
        view.text+="Snapshot "+id+"\r\nCreated: "+created+" / schema "+std::to_string(schema)+" / "+bytes(length)+"\r\nCiphertext SHA-256: "+sha+"\r\n\r\n";
        view.choices.push_back({id,"Schema "+std::to_string(schema)+" / "+created+" / "+id.substr(0,8)});
    }
    view.text+=newest.empty()?"No encrypted backup yet.\r\n":"Latest backup: "+newest+"\r\n";
    view.text+=state.schema==0?"Source absent. Explicit create restores synthetic baseline.\r\n":state.schema==2?"No further registered migration.\r\n":schema_match?"Schema 1 backup available; exact content and migration plan checked at preview.\r\n":"Create a current schema 1 backup before migration.\r\n";
    view.text+="Restore is isolated. Reset returns to schema 1; delete quarantines the source. Reset/delete require a fresh exact backup and approval.";
    return view;
}
}
