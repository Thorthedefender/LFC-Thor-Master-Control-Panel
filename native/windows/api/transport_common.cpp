#include "transport.hpp"
#include <regex>
namespace lfc::owner {
bool valid_proof(std::string_view s){
    if(s.empty()||s.size()>4096)return false;
    for(unsigned char c:s)if(c<33||c>126)return false;
    return true;
}
bool owner_path(std::string_view s){
    static const std::regex r(R"(/owner/v1/windows/orgs/[a-f0-9-]{36}/events/[a-f0-9-]{36}/devices/[a-f0-9-]{36}/(enroll|session-open|session-status|step-up|session-close|revoke|targets-list|target-status|server-preview|server-approve|server-execute|server-diagnostics|server-config-preview|app-status|app-preview|app-approve|app-execute|db-status|db-preview|db-approve|db-execute|summary-status|update-status))");
    return std::regex_match(s.begin(),s.end(),r);
}
bool bound_owner_path(std::string_view s){
    static const std::regex r(R"(/owner/v1/windows/orgs/[a-f0-9-]{36}/events/[a-f0-9-]{36}/devices/[a-f0-9-]{36}/((device-admin|promotion)-(list|preview|approve|execute)|bench-check-(review|queue)))");
    return owner_path(s)||std::regex_match(s.begin(),s.end(),r);
}
bool local_origin(std::string_view s){
    static const std::regex r(R"(https://127\.0\.0\.1:([0-9]{1,5}))");
    std::cmatch m;
    if(!std::regex_match(s.data(),s.data()+s.size(),m,r))return false;
    int port=std::stoi(m[1].str());return port>=1&&port<=65535;
}
}
