#include "check.hpp"
#include <centerra/update.hpp>
int main() try {
    auto s = ephemeral();
    Trust t;
    auto id = t.enroll(s->public_key());
    auto one = make_update({"app", 1, 0, {1}}, *s), two = make_update({"app", 2, 1, {2}}, *s);
    Stage d(std::filesystem::current_path() / hex(random_bytes(16)));
    rejects([&] { make_update({"../app", 1, 0, {1}}, *s); });
    rejects([&] { install(two, d.path, t, "app", 0); });
    install(one, d.path, t, "app", 0);
    rejects([&] { install(one, d.path, t, "app", 0); });
    for (auto stop : {UpdateState::verified, UpdateState::staged, UpdateState::checked}) {
        rejects([&] {
            install(two, d.path, t, "app", 1,
                    [&](auto state) { require(state != stop, Code::io, "Simulated interruption"); });
        });
        check(recover(d.path, t, "app", 1).version == 1);
    }
    install(two, d.path, t, "app", 1);
    check(recover(d.path, t, "app", 2).payload == Bytes{2});
    rejects([&] { recover(d.path, t, "app", 3); });
    t.revoked.insert(id);
    rejects([&] { recover(d.path, t, "app", 1); });
    two[48] ^= 1;
    t.revoked.clear();
    rejects([&] { verify_update(two, t, "app", 1); });
    TEST_END
