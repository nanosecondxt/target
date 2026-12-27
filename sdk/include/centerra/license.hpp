#pragma once
#include "providers.hpp"
namespace centerra {
struct License {
    std::string product, id;
    uint32_t issued, expires, offline;
    std::set<std::string> features;
    bool allows(const std::string &feature) const { return features.contains(feature); }
};
Bytes issue(const License &, const Signer &);
License authorize(View, const Trust &, std::string_view product, uint32_t now,
                  const std::set<std::string> &revoked = {});
} // namespace centerra
