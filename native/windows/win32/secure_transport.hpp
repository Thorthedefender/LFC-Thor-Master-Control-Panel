#pragma once
#include "../api/transport.hpp"
namespace lfc::owner {
class WinHttpTransport final:public Transport {
    std::wstring host_;unsigned short port_;
public:
    explicit WinHttpTransport(std::string origin);
    std::string post(std::string_view path,std::string_view body,std::string_view proof) override;
};
}
