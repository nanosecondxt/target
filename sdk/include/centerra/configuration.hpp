#pragma once
#include "error.hpp"
#include <filesystem>
#include <nlohmann/json.hpp>
namespace centerra {
namespace fs = std::filesystem;
using Json = nlohmann::json;
std::string utf8(const fs::path &);
fs::path path_of(const std::string &);
Json parse(std::string_view text);
void fields(const Json &, std::initializer_list<std::string_view> allowed);
std::string identifier(const Json &);
std::uint32_t number(const Json &, std::uint32_t min = 1, std::uint32_t max = UINT32_MAX);
struct Project {
    Json config;
    fs::path base, assets, output;
    std::string preset;
    Json requirements;
};
inline constexpr std::string_view presets[] = {"light", "medium", "high", "enterprise", "maximum"};
Project load(const fs::path &file, std::string selected = {}, fs::path assets = {},
             fs::path output = {});
void safe_path(const fs::path &file, bool fresh = false);
} // namespace centerra
