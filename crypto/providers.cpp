#include <centerra/providers.hpp>
#include <algorithm>
#include <windows.h>
#include <dpapi.h>
#include <ncrypt.h>
namespace centerra {
// Named implementation namespace keeps MSVC RTTI independent of the checkout path.
namespace providers_internal {
struct Local {
    DATA_BLOB data{};
    ~Local() {
        if (data.pbData) {
            SecureZeroMemory(data.pbData, data.cbData);
            LocalFree(data.pbData);
        }
    }
    Bytes copy() const { return {data.pbData, data.pbData + data.cbData}; }
};
DATA_BLOB blob(View data) {
    require(!data.empty() && data.size() <= 16384, Code::malformed, "Invalid local key length");
    return {static_cast<DWORD>(data.size()), const_cast<BYTE *>(data.data())};
}
struct Handle {
    NCRYPT_HANDLE h{};
    ~Handle() {
        if (h)
            NCryptFreeObject(h);
    }
};
struct Stored final : Signer {
    Handle provider, key;
    explicit Stored(const std::wstring &name, bool hardware) {
        require(!name.empty() &&
                    NCryptOpenStorageProvider(
                        &provider.h, hardware ? MS_PLATFORM_CRYPTO_PROVIDER : MS_KEY_STORAGE_PROVIDER,
                        0) == 0 &&
                    NCryptOpenKey(provider.h, &key.h, name.c_str(), 0, NCRYPT_SILENT_FLAG) == 0,
                Code::policy, "Requested CNG provider or key unavailable");
    }
    Bytes public_key() const override {
        Bytes out(72);
        DWORD n = 0;
        require(NCryptExportKey(key.h, 0, BCRYPT_ECCPUBLIC_BLOB, nullptr, out.data(), 72, &n,
                                NCRYPT_SILENT_FLAG) == 0 &&
                    n == 72 && out[0] == 'E' && out[1] == 'C' && out[2] == 'S' && out[3] == '1',
                Code::policy, "P-256 signing key required");
        return out;
    }
    Bytes sign(View v) const override {
        auto h = sha256(v);
        Bytes sig(64);
        DWORD n = 0;
        require(NCryptSignHash(key.h, nullptr, h.data(), 32, sig.data(), 64, &n, NCRYPT_SILENT_FLAG) ==
                        0 &&
                    n == 64,
                Code::authentication, "CNG signing failed");
        return sig;
    }
};
} // namespace providers_internal
using namespace providers_internal;
Bytes protect_local(View v) {
    Local out;
    auto in = blob(v);
    require(CryptProtectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                             &out.data) != 0,
            Code::authentication, "DPAPI protection failed");
    return out.copy();
}
Secret unprotect_local(View v) {
    Local out;
    auto in = blob(v);
    require(CryptUnprotectData(&in, nullptr, nullptr, nullptr, nullptr, CRYPTPROTECT_UI_FORBIDDEN,
                               &out.data) != 0,
            Code::authentication, "DPAPI user or key mismatch");
    return Secret(out.copy());
}
Bytes create_key(Role r) {
    auto k = detail::create_private();
    Writer w;
    w.data.reserve(108);
    w.u32(static_cast<uint32_t>(r));
    w.add(k.view());
    Secret s(std::move(w.data));
    return protect_local(s.view());
}
std::unique_ptr<Signer> local_signer(View v, Role r) {
    auto k = unprotect_local(v);
    Reader reader(k.view());
    require(reader.u32() == static_cast<uint32_t>(r), Code::policy, "Wrong signing role");
    auto priv = reader.take(104);
    reader.end();
    return detail::import_private(priv);
}
std::unique_ptr<Signer> stored_signer(std::wstring name, bool hw) {
    return std::make_unique<Stored>(name, hw);
}
std::string Trust::enroll(View key) {
    require(key.size() == 72, Code::policy, "Invalid pinned key");
    auto id = hex(sha256(key));
    pins[id] = Bytes(key.begin(), key.end());
    return id;
}
Bytes signed_package(Role role, View v, const Signer &s) {
    Writer w;
    w.add(bytes("CPX1"));
    w.u32(static_cast<uint32_t>(role));
    auto pub = s.public_key();
    w.add(sha256(pub));
    w.blob(v);
    auto sig = s.sign(w.data);
    verify(pub, w.data, sig);
    w.add(sig);
    return std::move(w.data);
}
View authenticate(Role role, View v, const Trust &t) {
    require(v.size() <= limit && v.size() >= 108, Code::malformed, "Invalid signed package size");
    auto signed_part = v.first(v.size() - 64);
    Reader reader(signed_part);
    require(std::ranges::equal(reader.take(4), bytes("CPX1")) &&
                reader.u32() == static_cast<uint32_t>(role),
            Code::authentication, "Incorrect format or signing purpose");
    auto id = hex(reader.take(32));
    require(t.pins.contains(id) && !t.revoked.contains(id), Code::authentication,
            "Unknown or revoked key");
    verify(t.pins.at(id), signed_part, v.last(64));
    auto payload = reader.blob(limit);
    reader.end();
    return payload;
}
} // namespace centerra
