#pragma once
#define WIN32_LEAN_AND_MEAN
#define NOMINMAX
#include <windows.h>
namespace lfc::owner {
constexpr int open_registered_workspace=42;
constexpr int open_legacy_workspace=43;
bool has_registered_public_profile()noexcept;
int run_registered_workspace(HINSTANCE);
}
