#pragma once
#include "providers.hpp"
#include <functional>
namespace centerra::vm {
enum class Op : Byte {
    constant,
    add,
    sub,
    mul,
    div,
    band,
    bor,
    bxor,
    inv,
    eq,
    lt,
    jump,
    branch,
    call,
    load,
    store,
    host,
    ret
};
struct Instruction {
    Op op;
    Byte d = 0, a = 0, b = 0;
    uint32_t imm = 0;
};
using Function = std::vector<Instruction>;
using Module = std::vector<Function>;
using Hosts = std::map<uint32_t, std::function<uint32_t(uint32_t)>>;
struct Budget {
    uint32_t steps = 10000, depth = 16, words = 64;
};
Bytes encode(const Module &);
Module decode(View);
class Program {
    Module module;
    Hosts hosts;
    uint32_t execute(size_t, uint32_t, Budget &, uint32_t) const;

  public:
    explicit Program(Module, Hosts = {});
    static Program open(View, const Trust &, Hosts = {});
    uint32_t run(uint32_t argument, Budget budget = {}) const;
};
} // namespace centerra::vm
