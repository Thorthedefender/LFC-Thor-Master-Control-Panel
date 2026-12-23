#pragma once
#include <string>
#include <string_view>
namespace lfc::owner {
class Transport {
public:
    virtual ~Transport()=default;
    virtual bool bound_level0()const noexcept{return false;}
    virtual bool bound_bench_check()const noexcept{return bound_level0();}
    virtual bool registered_mode()const noexcept{return false;}
    virtual bool registered_fresh_check()const noexcept{return false;}
    virtual std::string post(std::string_view path,std::string_view body,std::string_view owner_proof)=0;
};
class CurlTransport final:public Transport {
    std::string origin_,ca_;
public:
    CurlTransport(std::string origin,std::string ca);
    std::string post(std::string_view path,std::string_view body,std::string_view proof) override;
};
bool valid_proof(std::string_view);
bool owner_path(std::string_view);
bool bound_owner_path(std::string_view);
bool local_origin(std::string_view);
}
