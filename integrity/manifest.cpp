#include <centerra/manifest.hpp>
#include <centerra/configuration.hpp>
#include <windows.h>
#include <wintrust.h>
#include <softpub.h>
namespace centerra {
namespace {
void component(const std::string &s) {
    identifier(s);
    require(s.back() != '.' && s.find_first_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") == s.npos, Code::malformed,
            "Use lowercase component IDs");
}
} // namespace
Bytes manifest(const Release &r, const Signer &s) {
    require(r.version > 0 && !r.components.empty() && r.components.size() <= 128, Code::config,
            "Invalid release");
    Writer w;
    w.text(identifier(r.project));
    w.text(identifier(r.build));
    w.u32(r.version);
    w.u32(1);
    w.u32(1);
    w.u32(static_cast<uint32_t>(r.components.size()));
    size_t total = 0;
    for (auto &[name, data] : r.components) {
        component(name);
        require(data.size() <= limit - total, Code::budget, "Release too large");
        total += data.size();
        w.text(name);
        w.add(sha256(data));
    }
    return signed_package(Role::release, w.data, s);
}
Release open_release(View input, const Trust &t, const fs::path &dir, std::string_view project,
                     uint32_t floor) {
    Reader r(authenticate(Role::release, input, t));
    Release result{identifier(r.text(96)), identifier(r.text(96)), r.u32(), {}};
    require(result.project == project && result.version >= floor && result.version && r.u32() == 1 &&
                r.u32() == 1,
            Code::policy, "Incompatible product, release or policy");
    auto count = r.u32();
    require(count && count <= 128, Code::malformed, "Invalid component count");
    size_t remaining = limit;
    for (uint32_t i = 0; i < count; ++i) {
        auto id = r.text(96);
        component(id);
        auto digest = r.take(32);
        auto data = read_file(dir / path_of(id), remaining);
        remaining -= data.size();
        require(std::ranges::equal(sha256(data), digest), Code::authentication,
                "Component hash mismatch");
        require(result.components.emplace(id, std::move(data)).second, Code::malformed,
                "Duplicate component");
    }
    r.end();
    return result;
}
void authenticode(const fs::path &file, std::string_view expected_thumbprint) {
    auto p = fs::absolute(file).lexically_normal();
    safe_path(p);
    WINTRUST_FILE_INFO f{};
    f.cbStruct = sizeof(f);
    f.pcwszFilePath = p.c_str();
    WINTRUST_DATA d{};
    d.cbStruct = sizeof(d);
    d.dwUIChoice = WTD_UI_NONE;
    d.fdwRevocationChecks = WTD_REVOKE_WHOLECHAIN;
    d.dwUnionChoice = WTD_CHOICE_FILE;
    d.pFile = &f;
    d.dwStateAction = WTD_STATEACTION_VERIFY;
    d.dwProvFlags = WTD_CACHE_ONLY_URL_RETRIEVAL;
    GUID action = WINTRUST_ACTION_GENERIC_VERIFY_V2;
    auto result = WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &d);
    // Check the exact leaf selected by the trust provider before releasing its state.
    // The SHA-1 thumbprint identifies the certificate. SignTool uses SHA-256 for the file.
    Byte thumbprint[20]{};
    DWORD size = sizeof(thumbprint);
    bool found = false;
    if (result == ERROR_SUCCESS && !expected_thumbprint.empty() && d.hWVTStateData) {
        auto provider = WTHelperProvDataFromStateData(d.hWVTStateData);
        auto signer = provider ? WTHelperGetProvSignerFromChain(provider, 0, FALSE, 0) : nullptr;
        if (signer && signer->csCertChain && signer->pasCertChain && signer->pasCertChain[0].pCert)
            found = CertGetCertificateContextProperty(signer->pasCertChain[0].pCert,
                                                      CERT_SHA1_HASH_PROP_ID, thumbprint, &size) &&
                    size == sizeof(thumbprint);
    }
    d.dwStateAction = WTD_STATEACTION_CLOSE;
    WinVerifyTrust(static_cast<HWND>(INVALID_HANDLE_VALUE), &action, &d);
    require(result == ERROR_SUCCESS, Code::authentication,
            "Authenticode or cached revocation check failed");
    require(expected_thumbprint.empty() || (found && hex(thumbprint) == expected_thumbprint),
            Code::authentication, "Unexpected signing certificate");
}
} // namespace centerra
