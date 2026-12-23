#pragma once
#include "../api/transport.hpp"
#include "owner_device_proof.hpp"
#include <chrono>
#include <memory>
#include <string>
namespace lfc::owner {
std::string encode64(std::string_view raw);
std::string decode64(std::string_view encoded,std::size_t limit);
struct DeviceKey {
    virtual ~DeviceKey()=default;
    virtual std::string public_spki()const=0;
    virtual std::string sign(std::string_view verified_transcript)const=0;
};
struct BoundProfile {
    std::string origin,org,event,device,peer,ca_der,ca_sha,key_sha,registered_sha;
    std::int64_t issued,expires;
    std::chrono::steady_clock::time_point deadline;
    bool active()const noexcept;
    bool registered()const noexcept{return !registered_sha.empty();}
};
BoundProfile parse_bound_profile(std::string_view raw,std::string_view independent,
    const lfc::owner_device::Sha256&,bool loopback_test=false);
BoundProfile parse_registered_profile(std::string_view raw,std::string_view independent_ca,std::string_view independent_profile,
    const lfc::owner_device::Sha256&);
class BoundDeviceTransport final: public Transport {
    BoundProfile p_;std::shared_ptr<DeviceKey> key_;lfc::owner_device::Sha256 hash_;std::string tls_pin_,registered_token_hash_;
    std::int64_t registered_expiry_=0;std::chrono::steady_clock::time_point registered_deadline_{};
    std::string request(std::string_view path,std::string_view body,std::string_view proof,
                        std::string_view challenge={},std::string_view signature={});
public:
    BoundDeviceTransport(BoundProfile,std::shared_ptr<DeviceKey>,lfc::owner_device::Sha256,std::string tls_pin);
    bool bound_level0()const noexcept override{return !p_.registered();}
    bool bound_bench_check()const noexcept override{return true;}
    bool registered_mode()const noexcept override{return p_.registered();}
    bool registered_fresh_check()const noexcept override;
    std::string registered_login(std::string& password,std::string& otp);
    std::string post(std::string_view path,std::string_view body,std::string_view proof)override;
};
}
