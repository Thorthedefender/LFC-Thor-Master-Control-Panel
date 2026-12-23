#pragma once
#include "../api/operation_journal.hpp"
#include <memory>
namespace lfc::owner {
// A separate user-scoped Windows credential; sign-out/forget proof never deletes it.
std::unique_ptr<OperationJournal> owner_operation_vault(Scope,std::string trust);
std::unique_ptr<OperationJournal> registered_check_vault(Scope,std::string trust);
}
