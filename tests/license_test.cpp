#include "check.hpp"
#include <centerra/license.hpp>
int main() try {
    auto s = ephemeral();
    Trust t;
    auto id = t.enroll(s->public_key());
    License l{"app", "id", 100, 200, 50, {"a", "b"}};
    auto data = issue(l, *s);
    auto ok = authorize(data, t, "app", 120);
    check(ok.allows("b") && !ok.allows("unknown"));
    for (auto n : {99, 150, 200})
        rejects([&] { authorize(data, t, "app", n); });
    rejects([&] { authorize(data, t, "other", 120); });
    rejects([&] { authorize(data, t, "app", 120, {"id"}); });
    t.revoked.insert(id);
    rejects([&] { authorize(data, t, "app", 120); });
    t.revoked.clear();
    data[50] ^= 1;
    rejects([&] { authorize(data, t, "app", 120); });
    TEST_END
