#pragma once
#include "providers.hpp"
#include <functional>
namespace centerra {
enum class UpdateState { verified, staged, checked, committed };
struct Update {
    std::string product;
    uint32_t version, minimum;
    Bytes payload;
};
Bytes make_update(const Update &, const Signer &);
Update verify_update(View, const Trust &, std::string_view product, uint32_t current);
Update recover(const std::filesystem::path &, const Trust &, std::string_view product, uint32_t floor);
void install(View, const std::filesystem::path &, const Trust &, std::string_view product,
             uint32_t floor, std::function<void(UpdateState)> before_commit = {});
} // namespace centerra
