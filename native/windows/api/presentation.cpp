#include "presentation.hpp"
#include "client.hpp"
#include <set>
#include <stdexcept>
namespace lfc::owner::presentation {
namespace {
[[noreturn]] void deny(){throw std::invalid_argument("Invalid owner display data");}
const Object& object(const Json& value){return value.as<Object>();}
const Array& rows(const Json& value,const char* key,std::size_t max){
    const auto& result=object(value).at(key).as<Array>();if(result.size()>max)deny();return result;
}
std::string text(const Object& o,const char* key,std::size_t max){
    const auto& s=o.at(key).as<std::string>();if(s.empty()||s.size()>max)deny();
    for(unsigned char c:s)if(c<32||c==127)deny();
    return s;
}
std::int64_t number(const Object& o,const char* key){
    auto n=o.at(key).as<std::int64_t>();if(n<0)deny();return n;
}
std::string count(const Object& o,const char* key){return std::to_string(number(o,key));}
std::string money(std::int64_t n){return "USD "+std::to_string(n/100)+"."+(n%100<10?"0":"")+std::to_string(n%100);}
}
std::vector<Target> targets(const Json& data){
    std::vector<Target> out;std::set<std::string> seen;
    for(const auto& value:rows(data,"targets",100)){
        const auto& row=object(value);auto id=text(row,"target_id",36),kind=text(row,"kind",16),name=text(row,"name",128);
        if(!uuid(id)||(kind!="server"&&kind!="application"&&kind!="database")||!seen.insert(id).second)deny();
        out.push_back({std::move(id),std::move(kind),std::move(name)});
    }
    return out;
}
std::vector<Target> filter(const std::vector<Target>& source,std::string_view kind){
    std::vector<Target> out;
    if(kind!="all"&&kind!="server"&&kind!="application"&&kind!="database"&&kind!="none")deny();
    for(const auto& row:source)if(kind=="all"||row.kind==kind)out.push_back(row);
    return out;
}
std::vector<Choice> candidates(const Json& data){
    std::vector<Choice> out;std::set<std::string> seen;
    for(const auto& value:rows(data,"candidates",32)){
        const auto& row=object(value);auto sha=text(row,"sha256",64),version=text(row,"version",64);
        if(!hash256(sha)||!seen.insert(sha).second)deny();
        out.push_back({sha,version+" / "+sha.substr(0,12)});
    }
    return out;
}
std::vector<Choice> backups(const Json& data){
    std::vector<Choice> out;std::set<std::string> seen;
    for(const auto& value:rows(data,"backups",32)){
        const auto& row=object(value);auto id=text(row,"snapshot_id",36),digest=text(row,"sha256",64);
        if(!uuid(id)||!hash256(digest)||!seen.insert(id).second)deny();
        out.push_back({id,"Schema "+count(row,"schema_version")+" / "+text(row,"created_at",40)+" / "+id.substr(0,8)});
    }
    return out;
}
std::string summary(const Json& value){
    const auto& root=object(value);auto overall=text(root,"status",24);
    if(overall!="ready"&&overall!="partial"&&overall!="unavailable")deny();
    const auto& providers=object(root.at("providers"));
    if(providers.size()!=2)deny();
    const auto& staff=object(providers.at("LFC-Staff-System"));const auto& reg=object(providers.at("LFC-Reg-System"));
    std::string out="Ecosystem summary / TEST ONLY\r\nStatus: "+overall;
    auto staff_status=text(staff,"status",24),reg_status=text(reg,"status",24);
    if(staff_status=="ready"){
        const auto& d=object(staff.at("data"));
        out+="\r\n\r\nSTAFF AND CONVENTION OPERATIONS\r\nEvent: "+text(d,"event_state",24)+" / revision "+count(d,"event_revision")+
            "\r\nActive staff: "+count(d,"active_staff")+"\r\nShifts: "+count(d,"shift_count")+" / assigned "+count(d,"shift_assignments")+
            "\r\nVolunteer requests pending: "+count(d,"volunteer_pending")+"\r\nPanels pending / approved: "+count(d,"panel_pending")+" / "+count(d,"panel_approved")+
            "\r\nVendors pending / approved: "+count(d,"vendor_pending")+" / "+count(d,"vendor_approved")+
            "\r\nPublished program: "+count(d,"program_published")+"\r\nStaff as of "+text(d,"as_of",40);
    }else if(staff_status=="unavailable"&&staff.size()==1)out+="\r\n\r\nStaff operations unavailable; no cached figures.";else deny();
    if(reg_status=="ready"){
        const auto& d=object(reg.at("data"));const auto& f=object(d.at("finance"));
        if(!d.at("synthetic_only").as<bool>()||text(f,"currency",3)!="USD")deny();
        auto badges=number(d,"badge_count"),checkin=number(d,"checked_in"),captured=number(f,"captured_minor"),refunded=number(f,"refunded_minor"),net=number(f,"net_minor");
        auto pending=number(f,"pending_count"),pending_refunds=number(f,"pending_refund_count"),mismatches=number(f,"mismatch_count");
        auto reconciled=f.at("reconciled").as<bool>();
        if(checkin>badges||refunded>captured||captured-refunded!=net||reconciled!=(pending==0&&pending_refunds==0&&mismatches==0))deny();
        out+="\r\n\r\nREGISTRATION AND SYNTHETIC FINANCE\r\nAttendees: "+count(d,"attendee_count")+
            "\r\nOrders confirmed / pending: "+count(d,"confirmed_orders")+" / "+count(d,"pending_orders")+
            "\r\nChecked in: "+std::to_string(checkin)+" / "+std::to_string(badges)+
            "\r\nCaptured: "+money(captured)+"\r\nRefunded: "+money(refunded)+"\r\nNet: "+money(net)+
            "\r\nPending payments / refunds: "+std::to_string(pending)+" / "+std::to_string(pending_refunds)+
            "\r\nReconciled: "+(reconciled?"yes":"not yet")+"\r\nReg as of "+text(d,"as_of",40);
    }else if(reg_status=="unavailable"&&reg.size()==1)out+="\r\n\r\nRegistration/finance unavailable; no cached figures.";else deny();
    if(overall!="ready")out+="\r\n\r\nPartial or unavailable data; do not infer zeros or live service health.";
    return out;
}
}
