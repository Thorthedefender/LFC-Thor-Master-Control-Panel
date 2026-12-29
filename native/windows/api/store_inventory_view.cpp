#include "store_inventory_view.hpp"
#include "client.hpp"
#include <stdexcept>
namespace lfc::owner {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Invalid TEST owning-store inventory");}
void keys(const Object& row,std::initializer_list<const char*> fields){
    if(row.size()!=fields.size())deny();
    for(auto k:fields)if(!row.contains(k))deny();
}
const std::string& text(const Object& row,const char* key){return row.at(key).as<std::string>();}
std::int64_t number(const Object& row,const char* key){return row.at(key).as<std::int64_t>();}
bool null(const Object& row,const char* key){return std::holds_alternative<std::nullptr_t>(row.at(key).value);}
struct Store{const char* name;const char* owner;const char* label;};
constexpr Store stores[]={
    {"staff","LFC-Staff-System","Staff"},
    {"reg","LFC-Reg-System","Registration"},
    {"website","LFC-Website","Website"},
};
}
std::string registered_store_inventory_text(const Json& value,std::string_view event,std::int64_t now){
    const auto& outer=value.as<Object>();keys(outer,{"target_id","inventory"});
    if(!uuid(event)||text(outer,"target_id")!=event)deny();
    const auto& data=outer.at("inventory").as<Object>();
    keys(data,{"schema_version","profile","status","observed_at","current_sequence","generation","retained_anchor","pending_recovery","stores","read_only","live_health_checked","operations_enabled"});
    auto stamp=number(data,"observed_at");const auto& state=text(data,"status");const auto& rows=data.at("stores").as<Object>();
    if(number(data,"schema_version")!=1||text(data,"profile")!="test"||stamp<now-30||stamp>now+5||
       !data.at("read_only").as<bool>()||data.at("live_health_checked").as<bool>()||data.at("operations_enabled").as<bool>()||
       (state!="available"&&state!="busy"&&state!="unavailable"))deny();
    std::string out="TEST database inventory | READ ONLY\nStatus: "+state+"\n";
    if(stamp<=now)out+="Observation age: "+std::to_string(now-stamp)+" s\n";
    else out+="Observation clock offset: +"+std::to_string(stamp-now)+" s (within timestamp tolerance)\n";
    if(state!="available"){
        if(!rows.empty()||!null(data,"current_sequence")||!null(data,"generation")||!null(data,"retained_anchor")||!null(data,"pending_recovery"))deny();
        out+="No verified inventory snapshot in this observation. Live database health not checked. No changes made.\n";
        return out+(state=="busy"?"Test bench is busy. Refresh later. No cached values.\n":"Verified inventory unavailable. No cached values.\n");
    }
    auto seq=number(data,"current_sequence");auto generation=text(data,"generation");
    if(seq<1||seq>2147483647||(generation!="original"&&generation!="migrated"&&generation!="recovery"))deny();
    auto retained=data.at("retained_anchor").as<bool>();auto pending=data.at("pending_recovery").as<bool>();
    keys(rows,{"staff","reg","website"});
    out+="Verified snapshot metadata, not live database health. No changes made.\n\n";
    out+="Release sequence: "+std::to_string(seq)+" | Generation: "+generation+"\n";
    out+=std::string("Retained generation anchor: ")+(retained?"yes":"no")+" | Pending recovery: "+(pending?"yes":"no")+"\n";
    for(const auto& store:stores){
        const auto& row=rows.at(store.name).as<Object>();keys(row,{"owner","integrity","snapshot_bytes","applied_migrations","latest_migration"});
        auto bytes=number(row,"snapshot_bytes"),count=number(row,"applied_migrations"),latest=number(row,"latest_migration");
        if(text(row,"owner")!=store.owner||text(row,"integrity")!="verified"||bytes<100||bytes>16777216||count<0||count>1000||count!=latest)deny();
        out+="\n"+std::string(store.label)+" | Integrity verified\nMigration "+std::to_string(latest)+" | "+std::to_string(bytes)+" snapshot bytes\n";
    }
    return out;
}
}
