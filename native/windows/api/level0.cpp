#include "level0.hpp"
#include "client.hpp"
#include <set>
#include <regex>
#include <stdexcept>
namespace lfc::owner::level0 {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Invalid Level 0 response");}
const Object& obj(const Json& j){return j.as<Object>();}
void exact(const Object& o,std::initializer_list<const char*> fields){if(o.size()!=fields.size())deny();for(auto key:fields)if(!o.contains(key))deny();}
std::string str(const Object& o,const char* k){auto v=o.at(k).as<std::string>();if(v.empty()||v.size()>128)deny();for(unsigned char c:v)if(c<32||c>126)deny();return v;}
std::string hash(const Object& o,const char* k){auto v=str(o,k);if(!hash256(v))deny();return v;}
bool flag(const Object& o,const char* k){return o.at(k).as<bool>();}
std::int64_t number(const Object& o,const char* k){auto n=o.at(k).as<std::int64_t>();if(n<0||n>9007199254740991LL)deny();return n;}
std::string dev(const Json& j){
    auto& o=obj(j);exact(o,{"device_id","client","ipv6","spki_sha256"});
    auto id=str(o,"device_id"),client=str(o,"client"),ip=str(o,"ipv6"),fingerprint=hash(o,"spki_sha256");
    static const std::regex ula("[fF][cCdD][a-fA-F0-9:]{1,37}");
    if(!uuid(id)||(client!="windows"&&client!="android")||!std::regex_match(ip,ula))deny();
    return client+" "+id+" "+ip+" SHA256 "+fingerprint;
}
std::set<std::string> lanes(std::string_view t){
    if(t=="main-server")return {"foundation-core","foundation-shared","foundation-legacy-core","foundation-legacy-shared","staff-service","registration-service","owner-service"};
    if(t=="website")return {"website-service"};
    if(t=="staff-windows")return {"staff-windows"};
    if(t=="ordinary-android")return {"attendee-staff-android"};
    deny();
}
std::string release(const Json& j,std::string_view target){
    auto& o=obj(j);exact(o,{"release_id","manifest_sha256","sequence","lanes"});
    auto id=str(o,"release_id"), digest=hash(o,"manifest_sha256"); auto n=number(o,"sequence");
    if(!uuid(id)||n==0)deny();
    auto expected=lanes(target);auto& rows=obj(o.at("lanes"));if(rows.size()!=expected.size())deny();
    for(auto& [name,entry]:rows){
        if(!expected.contains(name))deny();
        auto& row=obj(entry);exact(row,{"version","sha256","dependencies"});(void)str(row,"version");(void)hash(row,"sha256");
        auto& deps=row.at("dependencies").as<Array>();if(deps.size()>32)deny();std::set<std::string> seen;
        for(auto& dep:deps){auto& d=obj(dep);exact(d,{"id","sha256"});if(!seen.insert(str(d,"id")).second)deny();(void)hash(d,"sha256");}
    }
    return id+" sequence "+std::to_string(n)+" SHA256 "+digest;
}
}
bool promotion_target(std::string_view t){return t=="main-server"||t=="website"||t=="staff-windows"||t=="ordinary-android";}
Listing devices(const Json& j,std::string_view self){
    auto& o=obj(j);exact(o,{"generation","reconciliation_required","registered","candidates"});auto generation=number(o,"generation");bool blocked=flag(o,"reconciliation_required");
    Listing out{"Registered devices / SYNTHETIC TEST ONLY\r\nGeneration "+std::to_string(generation)+(blocked?" / local reconciliation required":"")+"\r\n",{}};
    std::set<std::string> ids,keys;
    auto& registered=o.at("registered").as<Array>();auto& candidates=o.at("candidates").as<Array>();
    if(registered.size()>64||candidates.size()>32)deny();
    std::map<std::string,int> counts;
    for(auto& row:registered){(void)dev(row);++counts[str(obj(row),"client")];}
    for(auto key:{"registered","candidates"}){
        for(auto& row:o.at(key).as<Array>()){
            auto label=dev(row);auto& d=obj(row);auto id=str(d,"device_id");
            if(!ids.insert(id).second||!keys.insert(hash(d,"spki_sha256")).second)deny();
            bool add=std::string_view(key)=="candidates";
            out.text+=std::string(add?"Candidate: ":"Registered: ")+label+"\r\n";
            if(!blocked&&(add||(id!=self&&counts[str(d,"client")]>1)))
                out.options.push_back({add?"add":"remove",id,std::string(add?"Add ":"Remove ")+label,Json{Object{{"device",row},{"generation",Json{generation}}}}});
        }
    }
    return out;
}
Listing promotions(const Json& j){
    auto& o=obj(j);exact(o,{"simulation_only","production_install_allowed","targets"});
    if(!flag(o,"simulation_only")||flag(o,"production_install_allowed"))deny();
    Listing out{"Separate manual promotion targets / SIMULATION ONLY\r\n",{}};
    auto& targets=o.at("targets").as<Array>();if(targets.size()!=4)deny();std::set<std::string> seen;
    for(auto& item:targets){
        auto& row=obj(item);exact(row,{"target","installed","candidate","rollback","compatible","promote_eligible","rollback_eligible"});
        auto t=str(row,"target");if(!promotion_target(t)||!seen.insert(t).second)deny();
        auto before=release(row.at("installed"),t),candidate=release(row.at("candidate"),t),rollback=release(row.at("rollback"),t);
        out.text+=t+" / "+(flag(row,"compatible")?"compatible":"incompatible")+"\r\n Installed "+before+"\r\n Candidate "+candidate+"\r\n Rollback "+rollback+"\r\n";
        if(flag(row,"promote_eligible"))out.options.push_back({"promote",t,"Promote "+t,item});
        if(flag(row,"rollback_eligible"))out.options.push_back({"rollback",t,"Rollback "+t,item});
    }
    return out;
}
Json promotion_before_vector(const Json& report){
    (void)promotions(report); // Validate every independently listed target before projecting.
    Object vector;
    for(auto& item:obj(report).at("targets").as<Array>()){
        auto& row=obj(item);vector.emplace(str(row,"target"),row.at("installed"));
    }
    return Json{vector};
}
std::string review_device(const Json& j,const Selection& selected){
    auto& p=obj(j);exact(p,{"action","device","generation"});
    if(str(p,"action")!=selected.action||str(obj(p.at("device")),"device_id")!=selected.target||
        encode_json(p.at("device"))!=encode_json(obj(selected.expected).at("device"))||number(p,"generation")!=number(obj(selected.expected),"generation"))deny();
    return "Device "+selected.action+" "+dev(p.at("device"))+"\nGeneration "+std::to_string(number(p,"generation"));
}
std::string review_promotion(const Json& j,const Selection& selected){
    auto& p=obj(j);exact(p,{"target","direction","before","selected","affected_other_targets","simulation_only","production_install_allowed"});
    if(str(p,"target")!=selected.target||str(p,"direction")!=selected.action||!flag(p,"simulation_only")||flag(p,"production_install_allowed"))deny();
    auto& row=obj(selected.expected);
    if(encode_json(p.at("before"))!=encode_json(row.at("installed"))||
        encode_json(p.at("selected"))!=encode_json(row.at(selected.action=="promote"?"candidate":"rollback")))deny();
    auto before=release(p.at("before"),selected.target),after=release(p.at("selected"),selected.target);
    std::string affected;std::set<std::string> seen;
    for(auto& item:p.at("affected_other_targets").as<Array>()){
        auto t=item.as<std::string>();if(!promotion_target(t)||t==selected.target||!seen.insert(t).second)deny();affected+=" "+t;
    }
    return "SIMULATION "+selected.action+" "+selected.target+"\nBefore: "+before+"\nSelected: "+after+"\nAffected:"+affected;
}
}
