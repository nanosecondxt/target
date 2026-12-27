#include "check.hpp"
#include <centerra/vault.hpp>
int main() try {
    Stage d(std::filesystem::current_path() / hex(random_bytes(16)));
    publish(d.path / L"hello.txt", Bytes(8192, 65));
    publish(d.path / L"空.str", {});
    rejects([&] { publish(d.path / L"hello.txt", {}); });
    auto s = ephemeral();
    Trust t;
    t.enroll(s->public_key());
    auto a = pack(d.path, *s);
    check(a != pack(d.path, *s));
    Vault v(a, t);
    v.verify_all();
    check(v.count() == 2 && v.get("hello.txt")->view().size() == 8192 &&
          v.get("空.str")->view().empty());
    rejects([&] { v.get("bad"); });
    a.back() ^= 1;
    rejects([&] { Vault invalid(a, t); });
    auto raw = pack(d.path, *s, false);
    auto payload = authenticate(Role::vault, raw, t);
    Bytes changed(payload.begin(), payload.end());
    changed.back() ^= 1;
    rejects([&] { Vault(signed_package(Role::vault, changed, *s), t).verify_all(); });
    changed.pop_back();
    rejects([&] { Vault invalid(signed_package(Role::vault, changed, *s), t); });
    TEST_END
