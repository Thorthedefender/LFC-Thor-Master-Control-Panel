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
const Object* summary_section(const Object& section){
    auto state=text(section,"status",24);
    if(state=="ready"&&section.size()==2)return &object(section.at("data"));
    if(state=="unavailable"&&section.size()==1)return nullptr;
    deny();
}
bool event_state(const std::string& state,bool draft){
    return (draft&&state=="draft")||state=="published"||state=="closed"||state=="cancelled";
}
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
std::vector<Choice> candidates(const Json& data){return application(data).choices;}
std::vector<Choice> backups(const Json& data){return database(data).choices;}
std::string summary(const Json& value){
    const auto& root=object(value);auto overall=text(root,"status",24);
    if(overall!="ready"&&overall!="partial"&&overall!="unavailable")deny();
    const auto& providers=object(root.at("providers"));
    if(providers.size()!=2)deny();
    const auto& staff=object(providers.at("LFC-Staff-System"));const auto& reg=object(providers.at("LFC-Reg-System"));
    const auto* staff_data=summary_section(staff);const auto* reg_data=summary_section(reg);
    const int source_count=(staff_data?1:0)+(reg_data?1:0);
    if(staff_data&&!event_state(text(*staff_data,"event_state",24),true))deny();
    if(reg_data&&!event_state(text(*reg_data,"reference_state",24),false))deny();
    const auto& alignment=root.at("reference_aligned");
    const bool actual_aligned=source_count==2&&text(*staff_data,"event_state",24)==text(*reg_data,"reference_state",24)&&
        number(*staff_data,"event_revision")==number(*reg_data,"reference_revision");
    if(source_count==2?alignment.as<bool>()!=actual_aligned:!std::holds_alternative<std::nullptr_t>(alignment.value))deny();
    if(overall!=(source_count==0?"unavailable":actual_aligned?"ready":"partial"))deny();
    std::string out="Ecosystem summary / TEST ONLY\r\nStatus: "+overall;
    auto staff_status=text(staff,"status",24),reg_status=text(reg,"status",24);
    out+="\r\nSources available: "+std::to_string(source_count)+" / 2";
    if(source_count==2){
        const auto aligned=root.at("reference_aligned").as<bool>();
        out+=aligned?"\r\nEvent reference: aligned":"\r\nEvent reference: differs; review before using combined figures";
    }else out+="\r\nEvent reference: unavailable for comparison";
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
        out+="\r\n\r\nREGISTRATION AND SYNTHETIC FINANCE\r\nRegistration reference: "+text(d,"reference_state",24)+" / revision "+count(d,"reference_revision")+
            "\r\nAttendees: "+count(d,"attendee_count")+
            "\r\nOrders confirmed / pending: "+count(d,"confirmed_orders")+" / "+count(d,"pending_orders")+
            "\r\nChecked in: "+std::to_string(checkin)+" / "+std::to_string(badges)+"\r\nBadges not checked in: "+std::to_string(badges-checkin)+
            "\r\nCaptured: "+money(captured)+"\r\nRefunded: "+money(refunded)+"\r\nNet: "+money(net)+
            "\r\nPending payments / refunds: "+std::to_string(pending)+" / "+std::to_string(pending_refunds)+
            "\r\nLedger mismatches: "+std::to_string(mismatches)+"\r\nReconciled: "+(reconciled?"yes":"not yet")+"\r\nReg as of "+text(d,"as_of",40);
    }else if(reg_status=="unavailable"&&reg.size()==1)out+="\r\n\r\nRegistration/finance unavailable; no cached figures.";else deny();
    if(overall!="ready")out+="\r\n\r\nPartial or unavailable data; do not infer zeros or live service health.";
    return out;
}
}
