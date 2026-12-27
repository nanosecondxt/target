#include <centerra/configuration.hpp>
#include <centerra/vm.hpp>
#include <centerra/manifest.hpp>
#include <centerra/vault.hpp>
#include <centerra/license.hpp>
#include <centerra/update.hpp>
#include <random>
using namespace centerra;
namespace {
template <class F> void consume(F f) {
    try {
        f();
    } catch (const Error &) {
    }
}
} // namespace
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *input, size_t size) {
    if (!size || size > 1048576)
        return 0;
    View v(input, size);
    consume([&] { parse(std::string_view(reinterpret_cast<const char *>(input), size)); });
    consume([&] {
        vm::Program p(vm::decode(v));
        p.run(1, {256});
    });
    static const auto signer = ephemeral();
    static const auto trust = []() {
        Trust t;
        t.enroll(signer->public_key());
        return t;
    }();
    consume([&] { authenticate(Role::code, v, trust); });
    // Re-sign fuzz inputs to reach the parsers behind the signature check.
    consume([&] {
        switch (input[0] % 4) {
        case 0:
            Vault(signed_package(Role::vault, v.subspan(1), *signer), trust).verify_all();
            break;
        case 1:
            authorize(signed_package(Role::license, v.subspan(1), *signer), trust, "A", 10);
            break;
        case 2:
            verify_update(signed_package(Role::update, v.subspan(1), *signer), trust, "A", 1);
            break;
        case 3:
            open_release(signed_package(Role::release, v.subspan(1), *signer), trust,
                         "centerra-fuzz-nonexistent:invalid", "A", 1);
            break;
        }
    });
    return 0;
}
#ifndef CENTERRA_LIBFUZZER
int main() {
    std::mt19937 rng(12345);
    auto module = vm::encode({{{vm::Op::constant, 1, 0, 0, 7}, {vm::Op::ret, 0, 1}}});
    for (int i = 0; i < 512; ++i) {
        Bytes b(rng() % 1024 + 1);
        for (auto &x : b)
            x = static_cast<Byte>(rng());
        LLVMFuzzerTestOneInput(b.data(), b.size());
        auto mutation = module;
        mutation[rng() % module.size()] ^= static_cast<Byte>(rng());
        LLVMFuzzerTestOneInput(mutation.data(), mutation.size());
    }
}
#endif
