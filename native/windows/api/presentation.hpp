#pragma once
#include "json.hpp"
#include <string>
#include <vector>
namespace lfc::owner::presentation {
struct Target {std::string id,kind,name;};
struct Choice {std::string id,label;};
std::vector<Target> targets(const Json&);
std::vector<Target> filter(const std::vector<Target>&,std::string_view kind);
std::vector<Choice> candidates(const Json&);
std::vector<Choice> backups(const Json&);
std::string summary(const Json&);
}
