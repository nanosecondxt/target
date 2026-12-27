#include "check.hpp"
int main() try {
    auto abc = bytes("abc");
    check(hex(sha256(abc)) == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad");
    check(hex(sha384(abc)) == "cb00753f45a35e8bb5a03d699ac65007272c32ab0eded1631a8b605a43ff5bed8086072ba"
                              "1e7cc2358baeca134c825a7");
    Bytes key(32), n(12), p(16);
    auto b = detail::encrypt(key, n, {}, p);
    check(hex(b.ciphertext) == "cea7403d4d606b6e074ec5d3baf39d18");
    check(hex(b.tag) == "d0d1c8a799996bf0265b98b5d48ab919");
    check(hex(decrypt(key, n, {}, b.ciphertext, b.tag).view()) == hex(p));
    rejects([&] { decrypt(key, n, abc, b.ciphertext, b.tag); });
    b.tag[0] ^= 1;
    rejects([&] { decrypt(key, n, {}, b.ciphertext, b.tag); });
    auto empty = detail::encrypt(random_bytes(32), n, abc, {});
    check(empty.tag != Bytes(16));
    auto s = ephemeral();
    auto sig = s->sign(abc);
    verify(s->public_key(), abc, sig);
    rejects([&] { verify(ephemeral()->public_key(), abc, sig); });
    sig[0] ^= 1;
    rejects([&] { verify(s->public_key(), abc, sig); });
    Bytes salt, info;
    for (Byte i = 0; i < 13; ++i)
        salt.push_back(i);
    for (Byte i = 240; i < 250; ++i)
        info.push_back(i);
    check(hex(hkdf(Bytes(22, 11), salt, info).view()) ==
          "3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf");
    TEST_END
