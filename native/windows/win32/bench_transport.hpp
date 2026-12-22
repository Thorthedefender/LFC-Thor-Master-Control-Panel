#pragma once
#include "../api/transport.hpp"
#include "../bench/bench_import.hpp"
#include <stdexcept>
namespace lfc::owner {
class BenchTransport final:public Transport {
    std::shared_ptr<bench::BenchTls> session_;
public:
    explicit BenchTransport(std::shared_ptr<bench::BenchTls> session):session_(std::move(session)){
        if(!session_||session_->profile().audience!="owner-windows")throw std::invalid_argument("Owner Windows test profile required");
    }
    std::string post(std::string_view path,std::string_view body,std::string_view proof)override{
        return session_->request("owner",false,path,body,proof,{},bench::wall_seconds(),bench::monotonic_millis());
    }
};
}
