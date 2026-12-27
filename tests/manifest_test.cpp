#include "check.hpp"
#include <centerra/manifest.hpp>
int main() try {
    Stage d(std::filesystem::current_path() / hex(random_bytes(16)));
    auto s = ephemeral();
    Trust t;
    t.enroll(s->public_key());
    Release r{"app", "local", 2, {{"assets.bin", {1, 2, 3}}}};
    auto p = manifest(r, *s);
    publish(d.path / "assets.bin", r.components.at("assets.bin"));
    check(open_release(p, t, d.path, "app", 2).components == r.components);
    rejects([&] { open_release(p, t, d.path, "app", 3); });
    rejects([&] { open_release(p, t, d.path, "other", 1); });
    rejects([&] { authenticode(d.path / "assets.bin"); });
    r.components.at("assets.bin").clear();
    rejects([&] { open_release(manifest(r, *s), t, d.path, "app", 1); });
    TEST_END
