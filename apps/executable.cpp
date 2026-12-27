#include "commands.hpp"
#include <windows.h>
#include <commdlg.h>
#include <shlobj.h>
#include <algorithm>

namespace {
fs::path folder(REFKNOWNFOLDERID id) {
    PWSTR raw = nullptr;
    auto hr = SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &raw);
    std::unique_ptr<wchar_t, decltype(&CoTaskMemFree)> path(raw, CoTaskMemFree);
    require(SUCCEEDED(hr) && raw, Code::io, "Windows folder unavailable");
    return fs::path(raw);
}

bool exe_name(const fs::path &name) { return _wcsicmp(name.extension().c_str(), L".exe") == 0; }

// Only a format guard. This code never maps or runs the input image.
bool embedded_signature(View file) {
    auto word = [&](size_t offset) -> uint16_t {
        require(offset <= file.size() && file.size() - offset >= 2, Code::malformed, "Truncated EXE");
        return static_cast<uint16_t>(file[offset] | uint16_t(file[offset + 1]) << 8);
    };
    auto dword = [&](size_t offset) -> uint32_t {
        return uint32_t(word(offset)) | (uint32_t(word(offset + 2)) << 16);
    };
    require(word(0) == IMAGE_DOS_SIGNATURE, Code::malformed, "Expected a Windows EXE");
    size_t pe = dword(60);
    require(pe >= 64 && dword(pe) == IMAGE_NT_SIGNATURE, Code::malformed, "Invalid PE signature");
    auto characteristics = word(pe + 22);
    require((characteristics & IMAGE_FILE_EXECUTABLE_IMAGE) && !(characteristics & IMAGE_FILE_DLL),
            Code::malformed, "Expected an application, not a DLL");
    size_t opt = pe + 24;
    auto magic = word(opt);
    require(magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC || magic == IMAGE_NT_OPTIONAL_HDR64_MAGIC,
            Code::malformed, "Expected a PE32 or PE32+ application");
    size_t directory = magic == IMAGE_NT_OPTIONAL_HDR32_MAGIC ? 96 : 112;
    size_t opt_size = word(pe + 20);
    size_t sections = word(pe + 6);
    require(sections > 0 && sections <= 96 && opt_size >= directory &&
                opt + opt_size + 40 * sections <= file.size(),
            Code::malformed, "Invalid EXE headers");
    auto entries = dword(opt + directory - 4);
    require(entries <= (opt_size - directory) / 8, Code::malformed, "Incomplete EXE directory");
    if (entries <= IMAGE_DIRECTORY_ENTRY_SECURITY)
        return false;
    auto cert = opt + directory + 8 * IMAGE_DIRECTORY_ENTRY_SECURITY;
    return dword(cert) != 0 || dword(cert + 4) != 0;
}

std::string certificate(std::string value) {
    require(value.size() == 40, Code::usage,
            "Supply the 40 hexadecimal digits of your certificate thumbprint");
    for (char &c : value) {
        if (c >= 'A' && c <= 'F')
            c = static_cast<char>(c - 'A' + 'a');
        require((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f'), Code::usage,
                "Invalid certificate thumbprint");
    }
    return value;
}

void sign_copy(const fs::path &source, const fs::path &output, const Bytes &snapshot,
               const std::string &cert) {
    require(exe_name(output), Code::usage, "Output must end in .exe");
    safe_path(output, true);
    auto tool = folder(FOLDERID_ProgramFilesX86) / L"Windows Kits" / L"10" / L"bin" /
                CENTERRA_SDK_VERSION / L"x64" / L"signtool.exe";
    require(fs::is_regular_file(tool), Code::policy, "Install the matching Windows SDK signing tools");
    safe_path(tool);
    // Use a new staging directory, with a fixed filename and no shell or PATH resolution.
    Stage staging(output);
    auto copy = staging.path / L"application.exe";
    require(CopyFileW(source.c_str(), copy.c_str(), TRUE) != 0 && read_file(copy) == snapshot, Code::io,
            "Could not stage the original EXE");
    std::wstring args = L"\"" + tool.native() + L"\" sign /q /fd SHA256 /s My /sha1 " +
                        std::wstring(cert.begin(), cert.end()) + L" \"" + copy.native() + L"\"";
    STARTUPINFOW si{};
    si.cb = sizeof(si);
    PROCESS_INFORMATION process{};
    require(CreateProcessW(tool.c_str(), args.data(), nullptr, nullptr, FALSE, CREATE_NO_WINDOW, nullptr,
                           tool.parent_path().c_str(), &si, &process) != 0,
            Code::io, "Could not start Windows SDK SignTool");
    CloseHandle(process.hThread);
    DWORD status = 1;
    bool done = WaitForSingleObject(process.hProcess, INFINITE) == WAIT_OBJECT_0 &&
                GetExitCodeProcess(process.hProcess, &status);
    CloseHandle(process.hProcess);
    require(done && status == 0, Code::authentication,
            "SignTool failed. Check your current-user code-signing certificate and private key");
    require(embedded_signature(read_file(copy)), Code::authentication, "No embedded signature produced");
    authenticode(copy, cert);
    require(MoveFileExW(copy.c_str(), output.c_str(), MOVEFILE_WRITE_THROUGH) != 0, Code::io,
            "Unable to publish new signed copy");
}

Json detached(bool create, const fs::path &input, const Bytes &snapshot, const fs::path &keys) {
    auto receipt = input;
    receipt += L".cpxsig";
    if (create) {
        safe_path(receipt, true);
        if (!fs::exists(keys)) {
            Stage initial(keys);
            auto key = create_key(Role::executable);
            auto signer = local_signer(key, Role::executable);
            publish(initial.path / L"exe.dpapi", key);
            publish(initial.path / L"exe.pub", signer->public_key());
            initial.commit();
        }
    }
    Trust trust;
    auto id = trust.enroll(read_file(keys / L"exe.pub", 72));
    Writer payload;
    payload.text(utf8(input.filename()));
    payload.add(sha256(snapshot));
    Bytes data;
    if (create) {
        auto key = local_signer(read_file(keys / L"exe.dpapi", 16384), Role::executable);
        data = signed_package(Role::executable, payload.data, *key);
    } else
        data = read_file(receipt, 4096);
    require(std::ranges::equal(authenticate(Role::executable, data, trust), payload.data),
            Code::authentication, "EXE name or content changed");
    if (create)
        publish(receipt, data);
    return {{"message", create ? "Detached signature saved. EXE unchanged."
                               : "EXE matches its detached signature."},
            {"signature", utf8(receipt)},
            {"keyId", id},
            {"embedded", false}};
}
} // namespace

std::string select_executable() {
    std::wstring buf(32768, L'\0');
    OPENFILENAMEW dialog{};
    dialog.lStructSize = sizeof(dialog);
    dialog.hwndOwner = GetConsoleWindow();
    dialog.lpstrFilter = L"Windows applications (*.exe)\0*.exe\0\0";
    dialog.lpstrFile = buf.data();
    dialog.nMaxFile = static_cast<DWORD>(buf.size());
    dialog.lpstrTitle = L"Centerra Protect X - Select your application";
    dialog.Flags =
        OFN_FILEMUSTEXIST | OFN_PATHMUSTEXIST | OFN_NOCHANGEDIR | OFN_EXPLORER | OFN_DONTADDTORECENT;
    require(GetOpenFileNameW(&dialog) != 0, Code::usage, "No EXE selected");
    return utf8(fs::path(buf.c_str()));
}

Json executable_command(const std::string &cmd, const Options &options) {
    bool seal = cmd == "exe seal", check = cmd == "exe check", sign = cmd == "exe sign";
    require(seal || check || sign || cmd == "exe verify", Code::usage,
            "Unknown EXE command. See --help");
    for (auto &[k, v] : options)
        require(k == "--input" || ((seal || check) && k == "--keys") || (sign && k == "--output") ||
                    (!(seal || check) && k == "--cert"),
                Code::usage, "Unexpected EXE option");
    require(options.contains("--input"), Code::usage, "Missing --input");
    auto file = fs::absolute(path_of(options.at("--input"))).lexically_normal();
    require(exe_name(file), Code::usage, "Choose an .exe file");
    auto data = read_file(file);
    bool embedded = embedded_signature(data);
    if (seal || check) {
        auto keys = options.contains("--keys")
                        ? fs::absolute(path_of(options.at("--keys"))).lexically_normal()
                        : folder(FOLDERID_LocalAppData) / L"Centerra-EXE-Keys-v1";
        return detached(seal, file, data, keys);
    }
    auto cert = options.contains("--cert") ? certificate(options.at("--cert")) : std::string{};
    if (sign) {
        require(!cert.empty(), Code::usage, "Select a code-signing certificate with --cert");
        require(!embedded, Code::policy, "EXE already has a certificate table. Use exe verify");
        auto output = options.contains("--output")
                          ? fs::absolute(path_of(options.at("--output"))).lexically_normal()
                          : file.parent_path() / (file.stem().wstring() + L".signed.exe");
        sign_copy(file, output, data, cert);
        return {{"message", "Signed copy verified. Original unchanged."},
                {"output", utf8(output)},
                {"certificate", cert},
                {"timestamped", false}};
    }
    require(embedded, Code::authentication, "EXE has no embedded Authenticode signature");
    authenticode(file, cert);
    return {{"message", "Windows Authenticode verification passed."},
            {"certificatePinned", !cert.empty()}};
}
