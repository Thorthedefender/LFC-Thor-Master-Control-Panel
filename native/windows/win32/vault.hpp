#pragma once
#include "../api/client.hpp"
namespace lfc::owner {
void save_test_proof(const Scope&,std::string_view proof);
std::string load_test_proof(const Scope&);
void forget_test_proof(const Scope&);
}
