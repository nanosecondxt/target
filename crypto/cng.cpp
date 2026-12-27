#include <centerra/crypto.hpp>
#include <windows.h>
#include <bcrypt.h>
#include <algorithm>
namespace centerra {
// Named implementation namespace keeps MSVC RTTI independent of the checkout path.
namespace cng_internal {
void ok(NTSTATUS status) {
    if (!BCRYPT_SUCCESS(status))
        throw Error(Code::internal, "CNG operation failed (" + std::to_string(status) + ")");
}
ULONG count(size_t n) {
    require(n <= ULONG_MAX, Code::malformed, "Buffer too large");
    return static_cast<ULONG>(n);
}
PUCHAR ptr(View data) { return data.empty() ? nullptr : const_cast<PUCHAR>(data.data()); }
struct Algorithm {
    BCRYPT_ALG_HANDLE h{};
    explicit Algorithm(LPCWSTR name) { ok(BCryptOpenAlgorithmProvider(&h, name, nullptr, 0)); }
    Algorithm(const Algorithm &) = delete;
    ~Algorithm() {
        if (h)
            BCryptCloseAlgorithmProvider(h, 0);
    }
};
struct Key {
    BCRYPT_KEY_HANDLE h{};
    Key() = default;
    Key(const Key &) = delete;
    ~Key() {
        if (h)
            BCryptDestroyKey(h);
    }
};
struct Wipe {
    Bytes &b;
    ~Wipe() {
        if (!b.empty())
            SecureZeroMemory(b.data(), b.size());
    }
};
Bytes digest(LPCWSTR name, ULONG size, View data) {
    Algorithm a(name);
    Bytes out(size);
    ok(BCryptHash(a.h, nullptr, 0, ptr(data), count(data.size()), out.data(), size));
    return out;
}
void crypt(bool seal, View key, View nonce, View aad, View input, Bytes &tag, Bytes &out) {
    require(key.size() == 32 && nonce.size() == 12 && tag.size() == 16 && input.size() <= 67108864,
            Code::malformed, "Invalid GCM dimensions");
    Algorithm a(BCRYPT_AES_ALGORITHM);
    ok(BCryptSetProperty(a.h, BCRYPT_CHAINING_MODE, (PUCHAR)BCRYPT_CHAIN_MODE_GCM,
                         sizeof(BCRYPT_CHAIN_MODE_GCM), 0));
    Key k;
    ok(BCryptGenerateSymmetricKey(a.h, &k.h, nullptr, 0, ptr(key), 32, 0));
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO info;
    BCRYPT_INIT_AUTH_MODE_INFO(info);
    info.pbNonce = ptr(nonce);
    info.cbNonce = 12;
    info.pbAuthData = ptr(aad);
    info.cbAuthData = count(aad.size());
    info.pbTag = tag.data();
    info.cbTag = 16;
    ULONG n = 0;
    out.resize(input.size());
    auto op = seal ? BCryptEncrypt : BCryptDecrypt;
    auto status =
        op(k.h, ptr(input), count(input.size()), &info, nullptr, 0, ptr(out), count(out.size()), &n, 0);
    if (!seal)
        require(BCRYPT_SUCCESS(status), Code::authentication, "GCM authentication failed");
    ok(status);
    require(n == input.size(), Code::internal, "GCM output length mismatch");
}
struct Temporary final : Signer {
    Algorithm a{BCRYPT_ECDSA_P256_ALGORITHM};
    Key k;
    Temporary() {
        ok(BCryptGenerateKeyPair(a.h, &k.h, 256, 0));
        ok(BCryptFinalizeKeyPair(k.h, 0));
    }
    explicit Temporary(View blob) {
        require(blob.size() == 104, Code::authentication, "Invalid key blob");
        ok(BCryptImportKeyPair(a.h, nullptr, BCRYPT_ECCPRIVATE_BLOB, &k.h, ptr(blob), 104, 0));
    }
    Bytes public_key() const override {
        Bytes data(72);
        ULONG n = 0;
        ok(BCryptExportKey(k.h, nullptr, BCRYPT_ECCPUBLIC_BLOB, data.data(), 72, &n, 0));
        require(n == 72, Code::internal, "Invalid public key size");
        return data;
    }
    Bytes sign(View data) const override {
        auto hash = sha256(data);
        Bytes sig(64);
        ULONG n = 0;
        ok(BCryptSignHash(k.h, nullptr, hash.data(), 32, sig.data(), 64, &n, 0));
        require(n == 64, Code::internal, "Invalid signature size");
        return sig;
    }
};
} // namespace cng_internal
using namespace cng_internal;
Secret::~Secret() {
    if (!data_.empty())
        SecureZeroMemory(data_.data(), data_.size());
}
std::string hex(View data) {
    std::string out;
    constexpr char digits[] = "0123456789abcdef";
    for (auto x : data) {
        out += digits[x >> 4];
        out += digits[x & 15];
    }
    return out;
}
Bytes sha256(View v) { return digest(BCRYPT_SHA256_ALGORITHM, 32, v); }
Bytes sha384(View v) { return digest(BCRYPT_SHA384_ALGORITHM, 48, v); }
Bytes random_bytes(size_t n) {
    require(n > 0 && n <= 1048576, Code::malformed, "Invalid RNG request");
    Bytes b(n);
    ok(BCryptGenRandom(nullptr, b.data(), count(n), BCRYPT_USE_SYSTEM_PREFERRED_RNG));
    return b;
}
Secret hkdf(View ikm, View salt, View info) {
    require(!ikm.empty() && !salt.empty() && !info.empty(), Code::malformed,
            "HKDF requires key, salt and context");
    Algorithm a(BCRYPT_HKDF_ALGORITHM);
    Key key;
    ok(BCryptGenerateSymmetricKey(a.h, &key.h, nullptr, 0, ptr(ikm), count(ikm.size()), 0));
    ok(BCryptSetProperty(key.h, BCRYPT_HKDF_HASH_ALGORITHM, (PUCHAR)BCRYPT_SHA256_ALGORITHM,
                         sizeof(BCRYPT_SHA256_ALGORITHM), 0));
    ok(BCryptSetProperty(key.h, BCRYPT_HKDF_SALT_AND_FINALIZE, ptr(salt), count(salt.size()), 0));
    BCryptBuffer param{count(info.size()), KDF_HKDF_INFO, ptr(info)};
    BCryptBufferDesc desc{BCRYPTBUFFER_VERSION, 1, &param};
    Bytes result(32);
    Wipe wipe{result};
    ULONG n = 0;
    ok(BCryptKeyDerivation(key.h, &desc, result.data(), 32, &n, 0));
    require(n == 32, Code::internal, "HKDF size mismatch");
    return Secret(std::move(result));
}
Box detail::encrypt(View key, View nonce, View aad, View plain) {
    Box b{{}, Bytes(16)};
    crypt(true, key, nonce, aad, plain, b.tag, b.ciphertext);
    return b;
}
Secret decrypt(View key, View nonce, View aad, View cipher, View tag) {
    require(tag.size() == 16, Code::malformed, "Bad tag size");
    Bytes t(tag.begin(), tag.end()), plain;
    Wipe wipe{plain};
    crypt(false, key, nonce, aad, cipher, t, plain);
    return Secret(std::move(plain));
}
std::unique_ptr<Signer> ephemeral() { return std::make_unique<Temporary>(); }
Secret detail::create_private() {
    Temporary t;
    Bytes data(104);
    Wipe wipe{data};
    ULONG n = 0;
    ok(BCryptExportKey(t.k.h, nullptr, BCRYPT_ECCPRIVATE_BLOB, data.data(), 104, &n, 0));
    require(n == 104, Code::internal, "Invalid private key size");
    return Secret(std::move(data));
}
std::unique_ptr<Signer> detail::import_private(View v) { return std::make_unique<Temporary>(v); }
void verify(View pub, View message, View sig) {
    require(pub.size() == 72 && sig.size() == 64, Code::authentication,
            "Bad signature or key dimensions");
    Algorithm a(BCRYPT_ECDSA_P256_ALGORITHM);
    Key k;
    require(
        BCRYPT_SUCCESS(BCryptImportKeyPair(a.h, nullptr, BCRYPT_ECCPUBLIC_BLOB, &k.h, ptr(pub), 72, 0)),
        Code::authentication, "Invalid P-256 key");
    auto h = sha256(message);
    require(BCRYPT_SUCCESS(BCryptVerifySignature(k.h, nullptr, h.data(), 32, ptr(sig), 64, 0)),
            Code::authentication, "Signature rejected");
}
} // namespace centerra
