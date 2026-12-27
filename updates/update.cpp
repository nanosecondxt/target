#include <centerra/update.hpp>
#include <centerra/configuration.hpp>
#include <windows.h>
#include <charconv>
namespace centerra {
Bytes make_update(const Update &u, const Signer &s) {
    require(u.version > u.minimum && !u.payload.empty(), Code::policy,
            "Expected a newer nonempty update");
    Writer w;
    w.text(identifier(u.product));
    w.u32(u.version);
    w.u32(u.minimum);
    w.add(sha256(u.payload));
    w.blob(u.payload);
    return signed_package(Role::update, w.data, s);
}
namespace {
Update decode_update(View input, const Trust &trust, std::string_view product) {
    Reader r(authenticate(Role::update, input, trust));
    Update u{identifier(r.text(96)), r.u32(), r.u32(), {}};
    auto hash = r.take(32);
    auto data = r.blob(limit);
    r.end();
    require(u.product == product && u.version > u.minimum && !data.empty() &&
                std::ranges::equal(hash, sha256(data)),
            Code::authentication, "Update product or hash mismatch");
    u.payload.assign(data.begin(), data.end());
    return u;
}
struct Lock {
    HANDLE h;
    ~Lock() {
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
};
} // namespace
Update verify_update(View data, const Trust &t, std::string_view product, uint32_t current) {
    auto u = decode_update(data, t, product);
    require(u.minimum <= current && current < u.version, Code::policy,
            "Rollback or incompatible update");
    return u;
}
Update recover(const fs::path &root, const Trust &t, std::string_view product, uint32_t floor) {
    auto dir = fs::absolute(root).lexically_normal();
    safe_path(dir);
    uint32_t highest = 0;
    size_t count = 0;
    for (auto &e : fs::directory_iterator(dir)) {
        require(++count <= 4096, Code::budget, "Too many installed packages");
        auto name = utf8(e.path().filename());
        if (!name.starts_with("release-"))
            continue;
        uint32_t v = 0;
        auto end = name.data() + name.size();
        auto status = std::from_chars(name.data() + 8, end, v);
        require(status.ec == std::errc{} && status.ptr == end && v &&
                    name == "release-" + std::to_string(v),
                Code::malformed, "Invalid version directory");
        highest = std::max(highest, v);
    }
    require(highest && highest >= floor, Code::policy, "Missing release or version below trusted floor");
    auto u = decode_update(read_file(dir / ("release-" + std::to_string(highest)) / "package.cpupdate"),
                           t, product);
    require(u.version == highest, Code::authentication, "Substituted installation");
    return u;
}
void install(View data, const fs::path &root, const Trust &t, std::string_view product, uint32_t floor,
             std::function<void(UpdateState)> notify) {
    auto dir = fs::absolute(root).lexically_normal();
    safe_path(dir);
    Lock lock{CreateFileW((dir / "install.lock").c_str(), GENERIC_WRITE, 0, nullptr, OPEN_ALWAYS,
                          FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    require(lock.h != INVALID_HANDLE_VALUE, Code::io, "Cannot acquire install lock");
    uint32_t current = floor;
    for (auto &entry : fs::directory_iterator(dir))
        if (utf8(entry.path().filename()).starts_with("release-")) {
            current = recover(dir, t, product, floor).version;
            break;
        }
    auto u = verify_update(data, t, product, current);
    if (notify)
        notify(UpdateState::verified);
    Stage stage(dir / ("release-" + std::to_string(u.version)));
    publish(stage.path / "package.cpupdate", data);
    if (notify)
        notify(UpdateState::staged);
    auto check = read_file(stage.path / "package.cpupdate");
    require(std::ranges::equal(check, data) &&
                verify_update(check, t, product, current).version == u.version,
            Code::authentication, "Staged update changed");
    if (notify)
        notify(UpdateState::checked);
    stage.commit();
}
} // namespace centerra
