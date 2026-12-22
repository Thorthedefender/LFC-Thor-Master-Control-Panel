#pragma once
#include "bench_tls.hpp"
#include <windows.h>
#include <memory>
namespace lfc::bench {
std::int64_t wall_seconds() noexcept;
std::int64_t monotonic_millis() noexcept;
// Operator explicitly chooses a local public profile and types independent CA SHA.
std::shared_ptr<BenchTls> import_profile(HWND parent,std::string_view audience);
}
