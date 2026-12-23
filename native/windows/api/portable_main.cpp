#include "client.hpp"
#include "operation_journal.hpp"
#include "presentation.hpp"
#include "update_status.hpp"
#include "host_sample.hpp"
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
struct MemoryJournal final:OperationJournal{
    Scope scope;std::string raw;bool fail=false;
    explicit MemoryJournal(Scope s):scope(std::move(s)){}
    std::optional<Pending> read()override{if(raw.empty())return {};return decode_record(raw,scope,"test-ca");}
    void save(const Pending& p)override{if(fail)throw std::runtime_error("Unwritable journal");raw=encode_record(p,scope,"test-ca");}
};
struct Interrupted final:Transport{
    Transport& underlying;bool lose=false;unsigned mutations=0;explicit Interrupted(Transport& t):underlying(t){}
    std::string post(std::string_view path,std::string_view body,std::string_view proof)override{
        if(path.ends_with("-approve")||path.ends_with("-execute"))++mutations;
        auto response=underlying.post(path,body,proof);
        if(lose&&path.ends_with("server-execute")){lose=false;throw std::runtime_error("Lost acknowledgement");}
        return response;
    }
};
void state(const Json& body,const std::string& wanted){if(field(body,"state")!=wanted)throw std::runtime_error("Unexpected receipt state");}
}
int main(int argc,char** argv){
    try{
        if(argc==5&&std::string(argv[1])=="validate-update-json"){
            std::ifstream in(argv[2]);std::string raw((std::istreambuf_iterator<char>(in)),{});
            if(!in||raw.size()>16384)throw std::runtime_error("Invalid fixture");
            std::cout<<update_status_text(parse_json(raw),argv[3],argv[4],100);return 0;
        }
        if(argc==6&&std::string(argv[1])=="validate-host-json"){
            std::ifstream in(argv[2]);std::string raw((std::istreambuf_iterator<char>(in)),{});
            if(!in||raw.size()>16384)throw std::runtime_error("Invalid fixture");
            std::cout<<server_diagnostics_text(parse_json(raw),argv[3],argv[4],argv[5],100);return 0;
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
            auto result=client.summary_status();auto rendered=presentation::summary(result);auto expected=mode=="summary"?"ready":"partial";
            if(field(result,"status")!=expected)throw std::runtime_error("Summary status mismatch");
            const auto& section=result.as<Object>().at("providers").as<Object>().at("LFC-Reg-System").as<Object>();
            if(mode=="summary"){
                const auto& finance=section.at("data").as<Object>().at("finance").as<Object>();
                if(finance.at("captured_minor").as<std::int64_t>()!=1001||!finance.at("reconciled").as<bool>()||rendered.find("USD 10.01")==std::string::npos)throw std::runtime_error("Finance mismatch");
            }else if(section.size()!=1||section.at("status").as<std::string>()!="unavailable"||rendered.find("Registration/finance unavailable; no cached figures.")==std::string::npos)throw std::runtime_error("Stale data");
            client.sign_out();std::cout<<"Windows owner summary "<<expected<<" passed\n";return 0;
        }
        if(mode=="recovery"){
            Scope scope{argv[3],argv[4],argv[5]};MemoryJournal journal(scope);Interrupted transport(connection);
            const auto op="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
            {OwnerClient first(transport,scope,read_proof(argv[6]));first.enroll();first.open();first.attach_recovery(&journal);
             auto server=target(first.targets(),"server");first.step_up();first.server_preview(op,server,"restart");
             state(first.approve(),"approved");transport.lose=true;bool lost=false;
             try{first.execute();}catch(...){lost=true;}
             if(!lost||!first.pending_blocks_new()||journal.read()->state!="uncertain")throw std::runtime_error("Recovery not durable");
             first.sign_out();}
            {OwnerClient second(transport,scope,read_proof(argv[6]));second.enroll();second.open();second.attach_recovery(&journal);
             if(!second.can_execute()||!second.pending_blocks_new()||second.pending_summary().find(op)==std::string::npos)throw std::runtime_error("Recovery mismatch");
             auto receipt=second.execute();state(receipt,"completed");if(encode_json(receipt)!=encode_json(second.execute()))throw std::runtime_error("Recovery replay mismatch");
             if(journal.read()->state!="completed")throw std::runtime_error("Terminal recovery mismatch");
             second.sign_out();}
            auto original=journal.raw;bool denied=false;try{auto wrong=scope;wrong.device="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";decode_record(original,wrong,"test-ca");}catch(...){denied=true;}
            if(!denied)throw std::runtime_error("Wrong device recovery");
            denied=false;try{decode_record(original,scope,"other-ca");}catch(...){denied=true;}
            if(!denied)throw std::runtime_error("Wrong trust recovery");
            {OwnerClient fourth(transport,scope,read_proof(argv[6]));fourth.enroll();fourth.open();fourth.attach_recovery(&journal);
             fourth.server_preview("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb",target(fourth.targets(),"server"),"restart");
             journal.fail=true;auto before=transport.mutations;denied=false;
             try{fourth.approve();}catch(...){denied=true;}
             if(!denied||fourth.recovery_available()||transport.mutations!=before||journal.raw!=original)throw std::runtime_error("Unwritable journal sent approval");
             fourth.sign_out();journal.fail=false;}
            journal.raw="corrupted";
            {OwnerClient third(transport,scope,read_proof(argv[6]));third.enroll();third.open();third.attach_recovery(&journal);
             if(third.recovery_available()||third.can_execute()||!third.pending_blocks_new())throw std::runtime_error("Corrupt journal accepted");
             third.targets();third.sign_out();}
            std::cout<<"Owner Windows portable recovery passed\n";return 0;
        }
        auto inventory=client.targets();auto server=target(inventory,"server"),app=target(inventory,"application"),db=target(inventory,"database");
        auto targets=presentation::targets(inventory);
        if(presentation::filter(targets,"server").size()!=1||presentation::filter(targets,"application").front().id!=app||
            presentation::filter(targets,"database").front().id!=db||!presentation::filter(targets,"none").empty())throw std::runtime_error("Typed target chooser");
        auto duplicate=inventory;auto& duplicate_rows=std::get<Array>(std::get<Object>(duplicate.value).at("targets").value);duplicate_rows.push_back(duplicate_rows.front());
        bool duplicate_denied=false;try{presentation::targets(duplicate);}catch(...){duplicate_denied=true;}if(!duplicate_denied)throw std::runtime_error("Duplicate target accepted");
        if(field(client.target_status(server),"status")!="ready")throw std::runtime_error("Server unavailable");
        auto diagnostics=client.server_diagnostics_display(server);if(diagnostics.find("OS-visible test host resources")==std::string::npos||diagnostics.find("Load average (1/5/15 min")==std::string::npos)throw std::runtime_error("Host sample unavailable");client.server_config(server,200,2000);
        client.step_up();client.server_preview("11111111-1111-4111-8111-111111111111",server,"restart");
        state(client.approve(),"approved");auto result=client.execute();state(result,"completed");if(encode_json(result)!=encode_json(client.execute()))throw std::runtime_error("Replay mismatch");
        auto info=client.application_status(app);auto view=presentation::application(info);auto candidates=view.choices;
        if(candidates.size()!=2||view.text.find("Worker health: running")==std::string::npos||view.text.find("CURRENT VERIFIED ARTIFACT")==std::string::npos)throw std::runtime_error("Typed application status");
        auto malformed=info;std::get<Object>(malformed.value)["health"]=Json{std::string("unknown")};bool bad_report=false;
        try{presentation::application(malformed);}catch(...){bad_report=true;}if(!bad_report)throw std::runtime_error("Malformed app report accepted");
        malformed=info;std::get<Object>(malformed.value)["health"]=Json{std::string("stopped")};
        if(!presentation::application(malformed).choices.empty())throw std::runtime_error("Stopped application exposed update choices");
        malformed=info;auto& candidates_bad=std::get<Array>(std::get<Object>(malformed.value).at("candidates").value);candidates_bad.push_back(candidates_bad.front());bad_report=false;
        try{presentation::application(malformed);}catch(...){bad_report=true;}if(!bad_report)throw std::runtime_error("Duplicate candidate accepted");
        const auto& releases=info.as<Object>().at("candidates").as<Array>();
        std::string good,bad;
        for(auto& r:releases){if(field(r,"version")=="0.2.0-test")good=field(r,"sha256");if(field(r,"version")=="0.3.0-test")bad=field(r,"sha256");}
        client.application_preview("22222222-2222-4222-8222-222222222222",app,good);state(client.approve(),"approved");state(client.execute(),"completed");
        client.application_preview("33333333-3333-4333-8333-333333333333",app,bad);state(client.approve(),"approved");state(client.execute(),"failed");
        auto recovered_app=presentation::application(client.application_status(app));
        if(recovered_app.text.find("0.2.0-test")==std::string::npos||recovered_app.text.find("Worker health: running")==std::string::npos)throw std::runtime_error("Application rollback view mismatch");
        auto db_initial=presentation::database(client.database_status(db));
        if(db_initial.text.find("Schema version: 1")==std::string::npos||db_initial.text.find("Integrity: verified")==std::string::npos||!db_initial.choices.empty())throw std::runtime_error("Initial DB view invalid");
        const std::string backup="44444444-4444-4444-8444-444444444444";
        client.database_preview(backup,db,"backup",{});state(client.approve(),"approved");state(client.execute(),"completed");
        auto db_status=client.database_status(db);auto db_view=presentation::database(db_status);auto backups=db_view.choices;
        if(backups.size()!=1||backups.front().id!=backup||db_view.text.find("Latest backup:")==std::string::npos||db_view.text.find("Ciphertext SHA-256:")==std::string::npos)throw std::runtime_error("Backup choice mismatch");
        malformed=db_status;auto& bad_backup=std::get<Object>(std::get<Array>(std::get<Object>(malformed.value).at("backups").value).front().value);
        bad_backup["created_at"]=Json{std::string("2026-02-30T01:00:00.000Z")};bad_report=false;try{presentation::database(malformed);}catch(...){bad_report=true;}if(!bad_report)throw std::runtime_error("Invalid backup timestamp accepted");
        malformed=db_status;std::get<Object>(malformed.value)["fixture"]=Json{false};bad_report=false;try{presentation::database(malformed);}catch(...){bad_report=true;}if(!bad_report)throw std::runtime_error("Nonfixture DB report accepted");
        client.database_preview("55555555-5555-4555-8555-555555555555",db,"restore",backup);state(client.approve(),"approved");state(client.execute(),"completed");
        client.database_preview("66666666-6666-4666-8666-666666666666",db,"migrate",backup);state(client.approve(),"approved");state(client.execute(),"completed");
        auto migrated=presentation::database(client.database_status(db));
        if(migrated.text.find("Schema version: 2")==std::string::npos||migrated.text.find("Isolated restores: 1")==std::string::npos||migrated.text.find("No further registered migration")==std::string::npos)throw std::runtime_error("Migrated database view mismatch");
        auto lifecycle=[&](const std::string& id,const std::string& kind,std::optional<std::string> snapshot={}){
            client.database_preview(id,db,kind,snapshot);state(client.approve(),"approved");state(client.execute(),"completed");
        };
        lifecycle("77777777-7777-4777-8777-777777777777","update");
        const std::string current="88888888-8888-4888-8888-888888888888";
        lifecycle(current,"backup");lifecycle("99999999-9999-4999-8999-999999999999","reset",current);
        const std::string baseline="aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaaa";
        lifecycle(baseline,"backup");lifecycle("bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbbb","delete",baseline);
        auto absent=presentation::database(client.database_status(db));
        if(absent.text.find("Integrity: absent")==std::string::npos||absent.text.find("Source absent")==std::string::npos)throw std::runtime_error("Absent fixture view mismatch");
        lifecycle("cccccccc-cccc-4ccc-8ccc-cccccccccccc","create");
        if(presentation::database(client.database_status(db)).text.find("Schema version: 1")==std::string::npos)throw std::runtime_error("Create fixture view mismatch");
        client.sign_out();if(client.active())throw std::runtime_error("Signout failed");
        std::cout<<"Native-owner Windows portable TLS workflow and strict application/database views passed\n";return 0;
    }catch(const std::exception&){std::cerr<<"Owner test workflow denied or unavailable\n";return 2;}
}
