// Portable test: exact scope, journal-before-queue and uncertain same-ID recovery.
#pragma once
#include "../native/windows/api/client.hpp"
#include "../native/windows/api/operation_journal.hpp"
#include <cassert>
#include <ctime>
#include <stdexcept>
#include <thread>
#include <chrono>
namespace windows_bench_check_test {
using namespace lfc::owner;
inline Json text(std::string s){return Json{std::move(s)};}
class Journal final:public OperationJournal{
public:
    std::optional<Pending> record;Scope scope;bool fail=false;int writes=0;
    explicit Journal(Scope s):scope(std::move(s)){}
    std::optional<Pending> read()override{return record?std::optional<Pending>{decode_record(encode_record(*record,scope,"test-trust"),scope,"test-trust")}:std::nullopt;}
    void save(const Pending& p)override{if(fail)throw std::runtime_error("journal unavailable");record=decode_record(encode_record(p,scope,"test-trust"),scope,"test-trust");++writes;}
};
class Mock final:public Transport{
public:
    Scope scope{"11111111-1111-4111-8111-111111111111","22222222-2222-4222-8222-222222222222","33333333-3333-4333-8333-333333333333"};
    std::string request="44444444-4444-4444-8444-444444444444",digest=std::string(64,'a'),manifest=std::string(64,'b');
    std::int64_t expires=std::time(nullptr)+90,review_expires=std::time(nullptr)+50;
    Journal* journal=nullptr;int queues=0;bool bound=true,lose=false,changed=false,bad_scope=false,bad_receipt=false,bad_flag=false,unknown=false;
    bool bound_level0()const noexcept override{return bound;}
    Json response(std::string state){
        Json receipt=Json{nullptr};
        if(state=="completed")receipt=Json{Object{{"request_id",text(request)},{"manifest_sha256",text(bad_receipt?std::string(64,'c'):manifest)},
          {"queued_at",Json{std::int64_t(1000)}},{"expires_at",Json{std::int64_t(2800)}},{"claimed_at",Json{nullptr}},{"status",text("queued")},{"result",Json{nullptr}}}};
        return Json{Object{{"request_id",text(request)},{"actor_id",text(scope.device)},{"client",text("windows")},{"device_id",text(scope.device)},
            {"org_id",text(bad_scope?scope.device:scope.org)},{"event_id",text(scope.event)},{"review_digest",text(digest)},{"expires_at_epoch",Json{review_expires}},
            {"review",Json{Object{{"manifest_sha256",text(changed?std::string(64,'d'):manifest)},{"sequence",Json{std::int64_t(2)}},{"release_id",text(scope.event)}}}},
            {"state",text(state)},{"receipt",receipt},{"activation_authorized",Json{bad_flag}},{"actions_dispatch_authorized",Json{false}}}};
    }
    std::string post(std::string_view path,std::string_view body,std::string_view)override{
        auto command=path.substr(path.rfind('/')+1);auto f=parse_json(body).as<Object>();
        if(command=="session-open")return encode_json(Json{Object{{"session",text(std::string(43,'a'))},{"expires_at_epoch",Json{expires}}}});
        if(command=="session-status")return encode_json(Json{Object{{"state",text("verified")},{"client",text("windows")},{"org_id",text(scope.org)},{"event_id",text(scope.event)},{"device_id",text(scope.device)},{"owner_mfa",Json{true}},{"owner_operations_enabled",Json{false}},{"expires_at_epoch",Json{expires}}}});
        if(command=="step-up")return encode_json(Json{Object{{"state",text("fresh")},{"owner_operations_enabled",Json{false}}}});
        if(command=="bench-check-review"){
            assert(f.size()==2&&f.at("request_id").as<std::string>()==request);
            return encode_json(response("previewed"));
        }
        if(command=="bench-check-queue"){
            assert(f.size()==3&&f.at("request_id").as<std::string>()==request&&f.at("review_digest").as<std::string>()==digest);
            assert(journal&&journal->record&&(journal->record->state=="uncertain"||journal->record->state=="completed")&&journal->record->operation==request);
            ++queues;if(lose)throw std::runtime_error("lost response");
            return encode_json(response(unknown?"unknown":"completed"));
        }
        throw std::runtime_error("unexpected command");
    }
};
inline void run(){
    Mock transport;Journal journal(transport.scope);transport.journal=&journal;
    auto denied=[](auto fn){bool no=false;try{fn();}catch(...){no=true;}assert(no);};
    auto path="/owner/v1/windows/orgs/"+transport.scope.org+"/events/"+transport.scope.event+"/devices/"+transport.scope.device+"/bench-check-review";
    assert(bound_owner_path(path)&&!owner_path(path));assert(!bound_owner_path(path+"-evil"));
    OwnerClient client(transport,transport.scope,std::string(43,'a'));client.open();
    denied([&]{client.bench_check_review(transport.request);});client.attach_recovery(&journal);
    transport.bound=false;denied([&]{client.bench_check_review(transport.request);});transport.bound=true;
    transport.bad_scope=true;denied([&]{client.bench_check_review(transport.request);});transport.bad_scope=false;
    transport.bad_flag=true;denied([&]{client.bench_check_review(transport.request);});transport.bad_flag=false;
    auto valid_expiry=transport.review_expires;transport.review_expires=std::time(nullptr)+75;denied([&]{client.bench_check_review(transport.request);});assert(!client.has_pending());transport.review_expires=valid_expiry;
    Mock short_session;short_session.expires=std::time(nullptr)+20;short_session.review_expires=std::time(nullptr)+30;Journal short_journal(short_session.scope);short_session.journal=&short_journal;
    OwnerClient short_client(short_session,short_session.scope,std::string(43,'a'));short_client.open();short_client.attach_recovery(&short_journal);denied([&]{short_client.bench_check_review(short_session.request);});
    client.bench_check_review(transport.request);assert(client.can_execute()&&!client.can_approve());
    denied([&]{client.approve();});denied([&]{client.execute();});
    transport.changed=true;denied([&]{client.bench_check_queue();});assert(!journal.record&&transport.queues==0&&!client.pending_blocks_new());transport.changed=false;
    // Genuine elapsed untouched preview: no uncertain record, no POST, new review permitted.
    Mock expiring;Journal expired_journal(expiring.scope);expiring.journal=&expired_journal;
    expiring.review_expires=std::time(nullptr)+2;
    OwnerClient expired(expiring,expiring.scope,std::string(43,'a'));expired.open();expired.attach_recovery(&expired_journal);expired.bench_check_review(expiring.request);
    std::this_thread::sleep_for(std::chrono::seconds(3));
    denied([&]{expired.bench_check_queue();});assert(expiring.queues==0&&!expired_journal.record&&!expired.pending_blocks_new());
    journal.fail=true;denied([&]{client.bench_check_queue();});assert(transport.queues==0);journal.fail=false;
    OwnerClient restarted(transport,transport.scope,std::string(43,'a'));restarted.open();restarted.attach_recovery(&journal);
    restarted.bench_check_review(transport.request);
    transport.lose=true;denied([&]{restarted.bench_check_queue();});assert(journal.record->state=="uncertain"&&transport.queues==1);
    OwnerClient recovered(transport,transport.scope,std::string(43,'a'));recovered.open();recovered.attach_recovery(&journal);
    assert(recovered.pending_blocks_new()&&recovered.pending_operation()==transport.request);
    denied([&]{recovered.bench_check_review(transport.scope.org);});
    auto older=*journal.record;older.state="unknown";journal.save(older);
    OwnerClient unknown_recovery(transport,transport.scope,std::string(43,'a'));unknown_recovery.open();unknown_recovery.attach_recovery(&journal);
    unknown_recovery.bench_check_review(transport.request);
    assert(unknown_recovery.pending_blocks_new()&&journal.record->state=="uncertain");

    transport.lose=false;transport.changed=true;denied([&]{recovered.bench_check_queue();});assert(journal.record->state=="uncertain");
    transport.changed=false;transport.bad_receipt=true;denied([&]{recovered.bench_check_queue();});
    transport.bad_receipt=false;transport.unknown=true;recovered.bench_check_queue();assert(journal.record->state=="uncertain");
    transport.unknown=false;recovered.bench_check_queue();assert(journal.record->state=="completed"&&!recovered.pending_blocks_new());
    const auto writes=journal.writes;
    transport.lose=true;denied([&]{recovered.bench_check_queue();});assert(journal.record->state=="completed"&&!recovered.pending_blocks_new()&&journal.writes==writes);
    transport.lose=false;transport.unknown=true;denied([&]{recovered.bench_check_queue();});assert(journal.record->state=="completed"&&!recovered.pending_blocks_new()&&journal.writes==writes);
    transport.unknown=false;transport.bad_receipt=true;denied([&]{recovered.bench_check_queue();});assert(journal.record->state=="completed"&&journal.writes==writes);
    transport.bad_receipt=false;recovered.bench_check_queue();assert(journal.record->state=="completed"&&journal.writes==writes);

}
}
