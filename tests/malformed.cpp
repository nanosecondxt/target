#include "check.hpp"
#include <centerra/vault.hpp>
#include <centerra/vm.hpp>
int main() try {
    auto signer = ephemeral();
    Trust trust;
    trust.enroll(signer->public_key());
    auto valid = signed_package(Role::code, vm::encode({{{vm::Op::ret}}}), *signer);
    for (size_t n = 0; n < valid.size(); ++n)
        rejects([&] { vm::Program::open(View(valid).first(n), trust); });
    auto malformed = [&](View b) {
        rejects([&] { Vault v(signed_package(Role::vault, b, *signer), trust); });
    };
    auto wrap = protect_local(random_bytes(32));
    auto header = [&](uint32_t cipher, uint32_t count) {
        Writer w;
        w.u32(cipher);
        w.blob(wrap);
        w.u32(count);
        return w;
    };
    auto entry = [](Writer &w, uint32_t method, uint32_t plain, uint32_t stored) {
        w.text("file.txt");
        w.u32(method);
        w.u32(plain);
        w.u32(stored);
        w.add(Bytes(16));
    };
    malformed(header(1, 0).data);
    malformed(header(1, 2049).data);
    malformed(header(9, 1).data);
    auto dup = header(1, 2);
    entry(dup, 0, 0, 0);
    entry(dup, 0, 0, 0);
    malformed(dup.data);
    for (auto field : {0u, 1u, 2u, 3u}) {
        auto w = header(1, 1);
        if (field == 0)
            entry(w, 1, UINT32_MAX, 1);
        if (field == 1)
            entry(w, 2, 0, 0);
        if (field == 2)
            entry(w, 0, 1, UINT32_MAX);
        if (field == 3) {
            entry(w, 0, 0, 0);
            w.u32(0);
        }
        malformed(w.data);
    }
    Bytes key = random_bytes(32), nonce(12);
    auto box = detail::encrypt(key, nonce, {}, bytes("sensitive"));
    rejects([&] { decrypt(random_bytes(32), nonce, {}, box.ciphertext, box.tag); });
    box.ciphertext.front() ^= 1;
    rejects([&] { decrypt(key, nonce, {}, box.ciphertext, box.tag); });
    TEST_END
