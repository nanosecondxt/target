#include <centerra/vm.hpp>
namespace centerra::vm {
Bytes encode(const Module &m) {
    Writer w;
    w.u32(1);
    require(m.size() <= 16, Code::budget, "Too many functions");
    w.u32(static_cast<uint32_t>(m.size()));
    for (auto &f : m) {
        require(f.size() <= 4096, Code::budget, "Function too long");
        w.u32(static_cast<uint32_t>(f.size()));
        for (auto i : f) {
            Byte fields[] = {static_cast<Byte>(i.op), i.d, i.a, i.b};
            w.add(fields);
            w.u32(i.imm);
        }
    }
    return std::move(w.data);
}
Module decode(View v) {
    Reader r(v);
    require(r.u32() == 1, Code::malformed, "Unknown VM version");
    auto n = r.u32();
    require(n && n <= 16, Code::malformed, "Invalid module size");
    Module m(n);
    for (auto &f : m) {
        auto count = r.u32();
        require(count && count <= 4096, Code::malformed, "Invalid code length");
        while (count--) {
            auto x = r.take(4);
            f.push_back({Op(x[0]), x[1], x[2], x[3], r.u32()});
        }
    }
    r.end();
    return m;
}
Program Program::open(View v, const Trust &t, Hosts h) {
    return Program(decode(authenticate(Role::code, v, t)), std::move(h));
}
} // namespace centerra::vm
