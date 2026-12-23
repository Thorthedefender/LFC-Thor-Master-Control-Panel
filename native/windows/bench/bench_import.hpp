#pragma once
#include "bench_tls.hpp"
#include <windows.h>
#include <memory>
namespace lfc::bench {
std::int64_t wall_seconds() noexcept;
std::int64_t monotonic_millis() noexcept;
// Operator explicitly chooses a local public profile and types independent CA SHA.
std::string choose_public_profile_file(HWND parent);
std::string confirm_public_fingerprint(HWND parent,std::string_view fingerprint);
std::shared_ptr<BenchTls> import_profile(HWND parent,std::string_view audience);
}
