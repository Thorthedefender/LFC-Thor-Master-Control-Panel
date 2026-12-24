#pragma once
#include "json.hpp"
#include <string>
#include <string_view>
namespace lfc::owner {
std::string registered_host_diagnostics_text(const Json&,std::string_view org,std::string_view event,std::int64_t now);
std::string server_diagnostics_text(const Json&,std::string_view org,std::string_view event,std::string_view target,std::int64_t now);
}
