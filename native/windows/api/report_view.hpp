#pragma once
#include "json.hpp"
#include <string>
#include <string_view>
namespace lfc::owner {
std::string registered_reports_text(const Json&,std::string_view event,std::int64_t now);
}
