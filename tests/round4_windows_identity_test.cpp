#include "../native/windows/api/client_identity.hpp"
#include <string_view>
using namespace lfc::owner::identity;
static_assert(std::string_view(client_version)=="0.1.0-dev.27");
static_assert(std::wstring_view(legacy_title).find(L"| dev.27 |")!=std::wstring_view::npos);
static_assert(std::wstring_view(registered_title).find(L"| dev.27 |")!=std::wstring_view::npos);
static_assert(std::wstring_view(legacy_title).find(L"TEST only")!=std::wstring_view::npos);
static_assert(std::wstring_view(registered_title).find(L"Registered TEST")!=std::wstring_view::npos);
int main(){return 0;}
