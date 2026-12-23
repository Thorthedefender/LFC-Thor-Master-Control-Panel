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
    std::string origin,org,event,device,peer,ca_der,ca_sha,key_sha;
    std::int64_t issued,expires;
    std::chrono::steady_clock::time_point deadline;
    bool active()const noexcept;
};
BoundProfile parse_bound_profile(std::string_view raw,std::string_view independent,
    const lfc::owner_device::Sha256&,bool loopback_test=false);
class BoundDeviceTransport final: public Transport {
    BoundProfile p_;std::shared_ptr<DeviceKey> key_;lfc::owner_device::Sha256 hash_;std::string tls_pin_;
    std::string request(std::string_view path,std::string_view body,std::string_view proof,
                        std::string_view challenge={},std::string_view signature={});
public:
    BoundDeviceTransport(BoundProfile,std::shared_ptr<DeviceKey>,lfc::owner_device::Sha256,std::string tls_pin);
    bool bound_level0()const noexcept override{return true;}
    std::string post(std::string_view path,std::string_view body,std::string_view proof)override;
};
}
