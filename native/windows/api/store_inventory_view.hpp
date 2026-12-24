#pragma once
#include "json.hpp"
namespace lfc::owner {
std::string registered_store_inventory_text(const Json&,std::string_view event,std::int64_t now);
}
