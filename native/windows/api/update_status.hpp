#pragma once
#include "json.hpp"
#include <string>
#include <string_view>
namespace lfc::owner {
std::string update_status_text(const Json&,std::string_view org,std::string_view event,std::int64_t now);
}
