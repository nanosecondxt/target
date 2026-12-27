#include "check.hpp"
#include <centerra/providers.hpp>
int main() try {
    auto key = create_key(Role::release);
    auto s = local_signer(key, Role::release);
    rejects([&] { local_signer(key, Role::license); });
    auto p = signed_package(Role::release, bytes("test"), *s);
    Trust t;
    auto id = t.enroll(s->public_key());
    check(authenticate(Role::release, p, t).size() == 4);
    rejects([&] { authenticate(Role::update, p, t); });
    t.enroll(ephemeral()->public_key());
    t.revoked.insert(id);
    rejects([&] { authenticate(Role::release, p, t); });
    key[0] ^= 1;
    rejects([&] { local_signer(key, Role::release); });
    rejects([] { stored_signer(L"Centerra-absent-key-test", false); });
    TEST_END
