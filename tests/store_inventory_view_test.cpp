#include "../native/windows/api/store_inventory_view.hpp"
#include <cassert>
#include <iostream>
using namespace lfc::owner;
int main(){
    const std::string id="bdfc80c7-8d57-4618-a276-ff42a4d979af";
    auto good=parse_json(R"({"target_id":"bdfc80c7-8d57-4618-a276-ff42a4d979af","inventory":{"schema_version":1,"profile":"test","status":"available","observed_at":1000,"current_sequence":7,"generation":"recovery","retained_anchor":true,"pending_recovery":false,"stores":{"staff":{"owner":"LFC-Staff-System","integrity":"verified","snapshot_bytes":4096,"applied_migrations":19,"latest_migration":19},"reg":{"owner":"LFC-Reg-System","integrity":"verified","snapshot_bytes":512,"applied_migrations":14,"latest_migration":14},"website":{"owner":"LFC-Website","integrity":"verified","snapshot_bytes":8192,"applied_migrations":2,"latest_migration":2}},"read_only":true,"live_health_checked":false,"operations_enabled":false}})");
    auto rendered=registered_store_inventory_text(good,id,1000);
    assert(rendered.find("Staff | Integrity verified")!=std::string::npos&&rendered.find("Migration 19")!=std::string::npos&&rendered.find("Registration")!=std::string::npos&&rendered.find("Website")!=std::string::npos);
    assert(rendered.find("Status: available")!=std::string::npos);
    assert(rendered.find("Observation age: 0 s")!=std::string::npos);
    assert(registered_store_inventory_text(good,id,997).find("Observation clock offset: +3 s")!=std::string::npos);
    assert(registered_store_inventory_text(good,id,1028).find("Observation age: 28 s")!=std::string::npos);
    auto reject=[&](const Json& j,std::string_view target,std::int64_t now=1000){bool denied=false;try{(void)registered_store_inventory_text(j,target,now);}catch(...){denied=true;}assert(denied);};
    reject(good,"ae4b84ec-1483-40e3-bca8-779501a90344");reject(good,id,1031);reject(good,id,994);
    auto changed=good.as<Object>();auto row=changed.at("inventory").as<Object>();
    for(const auto& field:{"operations_enabled","live_health_checked"}){auto m=row;m[field]=Json{true};changed["inventory"]=Json{m};reject(Json{changed},id);}
    for(const auto& value:{"busy","unavailable"}){
        auto m=row;m["status"]=Json{std::string(value)};changed["inventory"]=Json{m};reject(Json{changed},id);
        m["stores"]=Json{Object{}};for(auto k:{"current_sequence","generation","retained_anchor","pending_recovery"})m[k]=Json{nullptr};changed["inventory"]=Json{m};
        auto result=registered_store_inventory_text(Json{changed},id,1000);
        assert(result.find("Migration")==std::string::npos);
        assert(result.find("Verified snapshot metadata")==std::string::npos);
        assert(result.find("No verified inventory snapshot in this observation.")!=std::string::npos);
        assert(result.find("No cached values.")!=std::string::npos);
        assert(result.find(std::string("Status: ")+value)!=std::string::npos);
        assert(result.find("Live database health not checked.")!=std::string::npos);
    }
    auto stores=row.at("stores").as<Object>();auto staff=stores.at("staff").as<Object>();
    for(auto key:{"path","sha256","credentials"}){auto r=staff;r[key]=Json{std::string("hidden")};auto rr=stores;rr["staff"]=Json{r};auto m=row;m["stores"]=Json{rr};changed["inventory"]=Json{m};reject(Json{changed},id);}
    for(auto n:{99,16777217}){auto r=staff;r["snapshot_bytes"]=Json{std::int64_t(n)};auto rr=stores;rr["staff"]=Json{r};auto m=row;m["stores"]=Json{rr};changed["inventory"]=Json{m};reject(Json{changed},id);}
    std::cout<<"Windows portable exact store inventory renderer passed\n";
}
