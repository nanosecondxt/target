#pragma once
#include "wire.hpp"
#include <set>
#include <map>
namespace centerra {
enum class Role : uint32_t { release = 1, license = 2, update = 3, code = 4, vault = 5, executable = 6 };
Bytes protect_local(View);
Secret unprotect_local(View);
Bytes create_key(Role);
std::unique_ptr<Signer> local_signer(View, Role);
std::unique_ptr<Signer> stored_signer(std::wstring name, bool hardware);
struct Trust {
    std::map<std::string, Bytes> pins;
    std::set<std::string> revoked;
    std::string enroll(View public_key);
};
Bytes signed_package(Role, View, const Signer &);
View authenticate(Role, View, const Trust &);
} // namespace centerra
