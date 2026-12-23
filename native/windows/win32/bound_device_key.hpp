#pragma once
#include "../connector/bound_transport.hpp"
#include <memory>
#include <string>

namespace lfc::owner {
struct LocalBoundDevice {
    std::string id;
    std::shared_ptr<DeviceKey> key;
};
LocalBoundDevice prepare_bound_device();
LocalBoundDevice load_bound_device(std::string_view approved_id);
std::string public_enrollment_records(const LocalBoundDevice&);
std::string native_sha256(std::string_view bytes);
std::string native_ca_spki_pin(std::string_view certificate_der);
}
