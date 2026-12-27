#include <centerra/runtime.h>
#include <centerra/vm.hpp>
using namespace centerra;
int main() {
    auto s = ephemeral();
    auto pub = s->public_key();
    auto data = signed_package(Role::code, vm::encode({{{vm::Op::inv, 1, 0}, {vm::Op::ret, 0, 1}}}), *s);
    uint32_t output = 0;
    auto run = [&] {
        return centerra_run_v1(data.data(), static_cast<uint32_t>(data.size()), pub.data(), 72, 42, 20,
                               &output);
    };
    if (run() != 0 || output != ~42u)
        return 1;
    data.back() ^= 1;
    return run() == static_cast<int>(Code::authentication) && output == ~42u ? 0 : 1;
}
