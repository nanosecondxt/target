#pragma once
#include "providers.hpp"
namespace centerra {
struct Release {
    std::string project, build;
    uint32_t version;
    std::map<std::string, Bytes> components;
};
Bytes manifest(const Release &, const Signer &);
Release open_release(View, const Trust &, const std::filesystem::path &directory,
                     std::string_view project, uint32_t floor);
void authenticode(const std::filesystem::path &, std::string_view expected_thumbprint = {});
} // namespace centerra
