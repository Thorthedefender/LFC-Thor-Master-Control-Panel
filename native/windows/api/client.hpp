#pragma once
#include "json.hpp"
#include "transport.hpp"
#include "level0.hpp"
#include <chrono>
#include <string>
#include <optional>

namespace lfc::owner {
struct Scope {std::string org,event,device;};
enum class Lane {server,application,database,device_admin,promotion,bench_check};
struct Pending {Lane lane;std::string operation,target,digest,state,actor,summary;std::int64_t before_generation=-1;};
class OperationJournal {
public:
    virtual ~OperationJournal()=default;
    virtual std::optional<Pending> read()=0;
    virtual void save(const Pending&)=0;
};
class OwnerClient final {
    Transport& transport_;
    Scope scope_;
    std::string proof_,session_;
    std::int64_t expiry_=0;
    std::optional<Pending> pending_;
    OperationJournal* journal_=nullptr;
    bool journal_required_=false,journal_ready_=false;
    std::vector<level0::Selection> level0_options_;
    std::optional<Json> level0_report_;
    std::chrono::steady_clock::time_point options_until_{};
    Json call(std::string_view command,Object fields,bool protected_call=true);
    Json preview(Lane lane,std::string operation,std::string target,Object fields);
    Json transition(std::string_view command);
    void validate_session(const Json&);
public:
    OwnerClient(Transport&,Scope,std::string proof);
    OwnerClient(const OwnerClient&)=delete;
    OwnerClient& operator=(const OwnerClient&)=delete;
    ~OwnerClient();
    void attach_recovery(OperationJournal*);
    bool recovery_available()const noexcept{return !journal_required_||journal_ready_;}
    std::string pending_summary()const;
    Json enroll();
    Json open();
    Json status();
    Json step_up();
    void sign_out(bool revoke=false) noexcept;
    Json summary_status();
    std::string update_status();
    Json targets();
    Json target_status(std::string target);
    Json server_diagnostics(std::string target);
    std::string server_diagnostics_display(std::string target);
    std::string registered_host_diagnostics();
    std::string registered_update_reports();
    std::string registered_store_inventory();
    Json server_config(std::string target,std::int64_t interval,std::int64_t timeout);
    Json application_status(std::string target);
    Json database_status(std::string target);
    Json server_preview(std::string op,std::string target,std::string action);
    Json application_preview(std::string op,std::string target,std::string sha);
    Json database_preview(std::string op,std::string target,std::string kind,std::optional<std::string> snapshot);
    level0::Listing device_admin_list();
    level0::Listing promotion_list();
    Json level0_preview(std::string op,std::string action,std::string target);
    Json bench_check_review(std::string request);
    Json bench_check_queue();
    bool fresh_registered_check()const noexcept{return transport_.registered_mode()&&transport_.registered_fresh_check();}
    bool bench_check_pending()const noexcept{return pending_&&pending_->lane==Lane::bench_check;}
    std::string pending_operation()const{return pending_?pending_->operation:std::string{};}
    Json approve();
    Json execute();
    bool active()const noexcept;
    bool has_pending()const noexcept{return pending_.has_value();}
    bool can_approve()const noexcept{return recovery_available()&&pending_&&!bench_check_pending()&&(pending_->state=="previewed"||pending_->state=="approval-uncertain");}
    bool can_execute()const noexcept{return recovery_available()&&pending_&&(!bench_check_pending()||transport_.bound_bench_check())&&((bench_check_pending()&&pending_->state=="previewed")||pending_->state=="approved"||pending_->state=="uncertain"||pending_->state=="completed"||pending_->state=="failed"||pending_->state=="unknown");}
    bool pending_blocks_new()const noexcept{return !recovery_available()||(pending_&&(pending_->state=="approved"||pending_->state=="uncertain"||pending_->state=="approval-uncertain"||pending_->state=="unknown"));}
};
bool uuid(std::string_view);
bool hash256(std::string_view);
void wipe(std::string&)noexcept;
}
