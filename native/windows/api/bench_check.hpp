#pragma once
#include "json.hpp"
#include <string>
namespace lfc::owner {
struct Scope;
namespace bench_check {
struct Review {
    std::string request,actor,digest,summary,state,receipt_status;
    std::int64_t expires;
};
Review validate(const Json&,const Scope&,std::string_view request);
}
}
