#include <centerra/vm.hpp>
namespace centerra::vm {
namespace {
void valid(bool v) { require(v, Code::malformed, "Invalid operand, type or control flow"); }
void verify_function(const Function &f, size_t fn, size_t n, const Hosts &hosts) {
    valid(!f.empty() && f.size() <= 4096);
    // A bit is set only if every incoming path initialized that register.
    std::vector<int> state(f.size(), -1);
    std::vector<size_t> work;
    auto merge = [&](size_t pc, int mask) {
        valid(pc < f.size());
        int next = state[pc] & mask;
        if (state[pc] != next) {
            state[pc] = next;
            work.push_back(pc);
        }
    };
    merge(0, 1);
    bool returned = false;
    while (!work.empty()) {
        auto pc = work.back();
        work.pop_back();
        int mask = state[pc];
        auto [op, d, a, b, k] = f[pc];
        auto read = [&](Byte r, bool flag = false) {
            valid(r < 16 && (r >= 14) == flag && (mask & (1 << r)));
        };
        auto write = [&](bool flag = false) {
            valid(d < 16 && (d >= 14) == flag);
            mask |= 1 << d;
        };
        using enum Op;
        switch (op) {
        case constant:
            valid(!a && !b);
            write();
            break;
        case add:
        case sub:
        case mul:
        case div:
        case band:
        case bor:
        case bxor:
        case eq:
        case lt:
            valid(!k);
            read(a);
            read(b);
            write(op == eq || op == lt);
            break;
        case inv:
            valid(!b && !k);
            read(a);
            write();
            break;
        case jump:
            valid(!d && !a && !b);
            merge(k, mask);
            continue;
        case branch:
            valid(!d && !b);
            read(a, true);
            merge(k, mask);
            break;
        case call:
            valid(!b && k > fn && k < n);
            read(a);
            write();
            break;
        case load:
            valid(!a && !b && k < 64);
            write();
            break;
        case store:
            valid(!d && !b && k < 64);
            read(a);
            break;
        case host:
            valid(!b && hosts.contains(k) && hosts.at(k));
            read(a);
            write();
            break;
        case ret:
            valid(!d && !b && !k);
            read(a);
            returned = true;
            continue;
        default:
            valid(false);
        }
        merge(pc + 1, mask);
    }
    valid(returned);
    for (auto mask : state)
        valid(mask != -1);
}
} // namespace
Program::Program(Module m, Hosts h) : module(std::move(m)), hosts(std::move(h)) {
    valid(!module.empty() && module.size() <= 16);
    for (size_t i = 0; i < module.size(); ++i)
        verify_function(module[i], i, module.size(), hosts);
}
} // namespace centerra::vm
