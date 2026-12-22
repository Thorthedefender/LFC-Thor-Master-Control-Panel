#pragma once
#include "json.hpp"
#include "transport.hpp"
#include <string>
#include <optional>

namespace lfc::owner {
struct Scope {std::string org,event,device;};
enum class Lane {server,application,database};
struct Pending {Lane lane;std::string operation,target,digest,state;std::int64_t before_generation=-1;};
class OwnerClient final {
    Transport& transport_;
    Scope scope_;
    std::string proof_,session_;
    std::int64_t expiry_=0;
    std::optional<Pending> pending_;
    Json call(std::string_view command,Object fields,bool protected_call=true);
    Json preview(Lane lane,std::string operation,std::string target,Object fields);
    Json transition(std::string_view command);
    void validate_session(const Json&);
public:
    OwnerClient(Transport&,Scope,std::string proof);
    OwnerClient(const OwnerClient&)=delete;
    OwnerClient& operator=(const OwnerClient&)=delete;
    ~OwnerClient();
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
    Json server_config(std::string target,std::int64_t interval,std::int64_t timeout);
    Json application_status(std::string target);
    Json database_status(std::string target);
    Json server_preview(std::string op,std::string target,std::string action);
    Json application_preview(std::string op,std::string target,std::string sha);
    Json database_preview(std::string op,std::string target,std::string kind,std::optional<std::string> snapshot);
    Json approve();
    Json execute();
    bool active()const noexcept;
    bool has_pending()const noexcept{return pending_.has_value();}
    bool can_approve()const noexcept{return pending_&&(pending_->state=="previewed"||pending_->state=="approval-uncertain");}
    bool can_execute()const noexcept{return pending_&&(pending_->state=="approved"||pending_->state=="uncertain"||pending_->state=="completed"||pending_->state=="failed"||pending_->state=="unknown");}
    bool pending_blocks_new()const noexcept{return pending_&&(pending_->state=="approved"||pending_->state=="uncertain"||pending_->state=="approval-uncertain"||pending_->state=="unknown");}
};
bool uuid(std::string_view);
bool hash256(std::string_view);
void wipe(std::string&)noexcept;
}
