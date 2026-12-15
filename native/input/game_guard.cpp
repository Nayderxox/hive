#include "input_capture.hpp"

#include <array>
#include <cctype>
#include <string_view>

namespace hive::input {

namespace {

constexpr std::array<std::string_view, 13> kProtectedGameExecutables = {
    "valorant-win64-shipping.exe",
    "riotclientservices.exe",
    "vgc.exe",
    "r5apex.exe",
    "cs2.exe",
    "fortniteclient-win64-shipping.exe",
    "league of legends.exe",
    "overwatch.exe",
    "cod.exe",
    "destiny2.exe",
    "easyanticheat.exe",
    "easyanticheat_eos.exe",
    "beservice.exe"
};

bool equals_ascii_ignore_case(std::string_view a, std::string_view b) {
    if (a.size() != b.size()) {
        return false;
    }
    for (size_t i = 0; i < a.size(); ++i) {
        const unsigned char ca = static_cast<unsigned char>(a[i]);
        const unsigned char cb = static_cast<unsigned char>(b[i]);
        if (std::tolower(ca) != std::tolower(cb)) {
            return false;
        }
    }
    return true;
}

}  // namespace

bool is_protected_game_process(std::string_view process_basename) {
    if (process_basename.empty()) {
        return false;
    }
    for (std::string_view candidate : kProtectedGameExecutables) {
        if (equals_ascii_ignore_case(process_basename, candidate)) {
            return true;
        }
    }
    return false;
}

}  // namespace hive::input
