#pragma once
#include "client.hpp"
namespace lfc::owner {
std::string encode_record(const Pending&,const Scope&,std::string_view trust);
Pending decode_record(std::string_view,const Scope&,std::string_view trust);
}
