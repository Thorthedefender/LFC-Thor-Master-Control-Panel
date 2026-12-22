#include "client.hpp"
#include "update_status.hpp"
#include <fstream>
#include <iostream>
#include <iterator>
#include <stdexcept>
using namespace lfc::owner;
namespace {
std::string read_proof(const char* path){std::ifstream in(path);std::string s;std::getline(in,s);if(!in||!valid_proof(s))throw std::runtime_error("Proof unavailable");return s;}
std::string field(const Json& j,const char* key){return j.as<Object>().at(key).as<std::string>();}
std::string target(const Json& j,const std::string& type){
    for(auto& row:j.as<Object>().at("targets").as<Array>())if(field(row,"kind")==type)return field(row,"target_id");
    throw std::runtime_error("Target unavailable");
}
void state(const Json& body,const std::string& wanted){if(field(body,"state")!=wanted)throw std::runtime_error("Unexpected receipt state");}
}
int main(int argc,char** argv){
    try{
        if(argc==5&&std::string(argv[1])=="validate-update-json"){
            std::ifstream in(argv[2]);std::string raw((std::istreambuf_iterator<char>(in)),{});
            if(!in||raw.size()>16384)throw std::runtime_error("Invalid fixture");
            std::cout<<update_status_text(parse_json(raw),argv[3],argv[4],100);return 0;
        }
        if(argc!=8)throw std::runtime_error("Expected local fixture args");
        CurlTransport connection(argv[1],argv[2]);OwnerClient client(connection,{argv[3],argv[4],argv[5]},read_proof(argv[6]));
        std::string mode=argv[7];client.enroll();client.open();
        if(mode=="deny"){return 3;}
        if(mode=="update-status"||mode=="update-status-arm313"){
            auto report=client.update_status();
            if(report.find("Committed sequence 1")==std::string::npos||report.find(mode=="update-status-arm313"?"owner-service: 0.1.0-dev.11":"owner-service: 0.1.0-dev.9")==std::string::npos||(mode=="update-status-arm313"&&report.find("Host: linux-armv7-cpython313")==std::string::npos)||
               report.find("No installation action.")==std::string::npos)throw std::runtime_error("Update status mismatch");
            client.sign_out();std::cout<<"Windows owner update status passed\n";return 0;
        }
        if(mode=="summary"||mode=="summary-partial"){
            auto result=client.summary_status();auto expected=mode=="summary"?"ready":"partial";
            if(field(result,"status")!=expected)throw std::runtime_error("Summary status mismatch");
            const auto& section=result.as<Object>().at("providers").as<Object>().at("LFC-Reg-System").as<Object>();
            if(mode=="summary"){
                const auto& finance=section.at("data").as<Object>().at("finance").as<Object>();
                if(finance.at("captured_minor").as<std::int64_t>()!=1001||!finance.at("reconciled").as<bool>())throw std::runtime_error("Finance mismatch");
            }else if(section.size()!=1||section.at("status").as<std::string>()!="unavailable")throw std::runtime_error("Stale data");
            client.sign_out();std::cout<<"Windows owner summary "<<expected<<" passed\n";return 0;
        }
        auto inventory=client.targets();auto server=target(inventory,"server"),app=target(inventory,"application"),db=target(inventory,"database");
        if(field(client.target_status(server),"status")!="ready")throw std::runtime_error("Server unavailable");
        client.server_diagnostics(server);client.server_config(server,200,2000);
        client.step_up();client.server_preview("11111111-1111-4111-8111-111111111111",server,"restart");
        state(client.approve(),"approved");auto result=client.execute();state(result,"completed");if(encode_json(result)!=encode_json(client.execute()))throw std::runtime_error("Replay mismatch");
        auto info=client.application_status(app);
        const auto& releases=info.as<Object>().at("candidates").as<Array>();
        std::string good,bad;
        for(auto& r:releases){if(field(r,"version")=="0.2.0-test")good=field(r,"sha256");if(field(r,"version")=="0.3.0-test")bad=field(r,"sha256");}
        client.application_preview("22222222-2222-4222-8222-222222222222",app,good);state(client.approve(),"approved");state(client.execute(),"completed");
        client.application_preview("33333333-3333-4333-8333-333333333333",app,bad);state(client.approve(),"approved");state(client.execute(),"failed");
        client.database_status(db);
        const std::string backup="44444444-4444-4444-8444-444444444444";
        client.database_preview(backup,db,"backup",{});state(client.approve(),"approved");state(client.execute(),"completed");
        client.database_preview("55555555-5555-4555-8555-555555555555",db,"restore",backup);state(client.approve(),"approved");state(client.execute(),"completed");
        client.database_preview("66666666-6666-4666-8666-666666666666",db,"migrate",backup);state(client.approve(),"approved");state(client.execute(),"completed");
        client.sign_out();if(client.active())throw std::runtime_error("Signout failed");
        std::cout<<"Native-owner Windows portable TLS workflow passed\n";return 0;
    }catch(const std::exception&){std::cerr<<"Owner test workflow denied or unavailable\n";return 2;}
}
