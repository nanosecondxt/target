#include "check.hpp"
#include <centerra/vm.hpp>
using namespace centerra::vm;
int main() try {
    using enum Op;
    Module m = {{{constant, 1, 0, 0, 1},
                 {add, 2, 0, 1},
                 {store, 0, 2, 0, 3},
                 {load, 3, 0, 0, 3},
                 {call, 4, 3, 0, 1},
                 {ret, 0, 4}},
                {{inv, 1, 0}, {ret, 0, 1}}};
    auto s = ephemeral();
    Trust t;
    t.enroll(s->public_key());
    auto code = signed_package(Role::code, encode(m), *s);
    auto p = Program::open(code, t);
    check(p.run(UINT32_MAX) == UINT32_MAX);
    rejects([&] { p.run(0, {1}); });
    rejects([&] { p.run(0, {100, 1}); });
    rejects([&] { p.run(0, {100, 2, 2}); });
    for (auto op : {sub, mul, Op::div, band, bor, bxor}) {
        m[0][1].op = op;
        check(Program(m).run(3) == ~(op == sub || op == bxor ? 2u : op == band ? 1u : 3u));
    }
    Function loop = {{lt, 14, 0, 0}, {branch, 0, 14, 0, 3}, {jump, 0, 0, 0, 0}, {ret, 0, 0}};
    rejects([&] { Program({loop}).run(1, {20}); });
    loop[0].op = eq;
    check(Program({loop}).run(1) == 1);
    for (auto i : Function{{add, 0, 0, 2},
                           {ret, 0, 19},
                           {eq, 1, 0, 0},
                           {jump, 0, 0, 0, 88},
                           {call, 1, 0, 0, 0},
                           {host, 0},
                           {Op(222)}})
        rejects([&] { Program invalid(Module{{i, {ret}}}); });
    check(Program({{{host, 1}, {ret, 0, 1}}}, {{0, [](auto x) { return x + 2; }}}).run(1) == 3);
    rejects([] { Program({{{Op::div, 0, 0, 0}, {ret}}}).run(0); });
    rejects([] {
        Program bad(Module{{{eq, 14, 0, 0}, {branch, 0, 14, 0, 3}, {constant, 1}, {ret, 0, 1}}});
    });
    auto raw = encode(m);
    raw.pop_back();
    rejects([&] { decode(raw); });
    TEST_END
