#include <centerra/vm.hpp>
#include <array>
namespace centerra::vm {
uint32_t Program::run(uint32_t value, Budget budget) const {
    require(budget.steps && budget.steps <= 1000000 && budget.depth <= 16 && budget.words <= 64,
            Code::budget, "Invalid execution budget");
    require(!module.empty(), Code::malformed, "Empty program");
    return execute(0, value, budget, 1);
}
uint32_t Program::execute(size_t id, uint32_t arg, Budget &budget, uint32_t depth) const {
    require(depth <= budget.depth, Code::budget, "VM call depth exhausted");
    std::array<uint32_t, 16> r{arg};
    std::array<uint32_t, 64> mem{};
    size_t pc = 0;
    for (;;) {
        if (!budget.steps)
            throw Error(Code::budget, "VM instruction limit");
        --budget.steps;
        auto [op, d, a, b, k] = module[id][pc++];
        using enum Op;
        switch (op) {
        case constant:
            r[d] = k;
            break;
        case add:
            r[d] = r[a] + r[b];
            break;
        case sub:
            r[d] = r[a] - r[b];
            break;
        case mul:
            r[d] = r[a] * r[b];
            break;
        case div:
            require(r[b] != 0, Code::malformed, "Division by zero");
            r[d] = r[a] / r[b];
            break;
        case band:
            r[d] = r[a] & r[b];
            break;
        case bor:
            r[d] = r[a] | r[b];
            break;
        case bxor:
            r[d] = r[a] ^ r[b];
            break;
        case inv:
            r[d] = ~r[a];
            break;
        case eq:
            r[d] = r[a] == r[b];
            break;
        case lt:
            r[d] = r[a] < r[b];
            break;
        case jump:
            pc = k;
            break;
        case branch:
            if (r[a])
                pc = k;
            break;
        case call:
            r[d] = execute(k, r[a], budget, depth + 1);
            break;
        case load:
        case store:
            require(k < budget.words, Code::budget, "VM local memory limit");
            if (op == load)
                r[d] = mem[k];
            else
                mem[k] = r[a];
            break;
        case host:
            r[d] = hosts.at(k)(r[a]);
            break;
        case ret:
            return r[a];
        default:
            throw Error(Code::internal, "Invalid verified opcode");
        }
    }
}
} // namespace centerra::vm
