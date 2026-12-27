#include "commands.hpp"
#include <windows.h>
#include <iostream>
#include <map>
using namespace centerra;

static bool terminal(DWORD id) {
    DWORD mode;
    return GetConsoleMode(GetStdHandle(id), &mode) != 0;
}
static void print(const std::string &s) {
    if (terminal(STD_OUTPUT_HANDLE)) {
        auto w = fs::path(std::u8string(s.begin(), s.end())).native();
        DWORD written = 0;
        WriteConsoleW(GetStdHandle(STD_OUTPUT_HANDLE), w.data(), static_cast<DWORD>(w.size()), &written,
                      nullptr);
    } else
        std::cout << s << std::flush;
}
static std::string prompt(const std::string &question) {
    print(question);
    wchar_t line[2048];
    DWORD n = 0;
    require(ReadConsoleW(GetStdHandle(STD_INPUT_HANDLE), line, 2048, &n, nullptr) && n &&
                line[n - 1] == L'\n',
            Code::usage, "Cannot read input");
    while (n && (line[n - 1] == L'\n' || line[n - 1] == L'\r'))
        --n;
    return utf8(std::wstring(line, n));
}
static void banner() {
    DWORD mode = 0;
    auto h = GetStdHandle(STD_OUTPUT_HANDLE);
    bool color = GetConsoleMode(h, &mode) && !GetEnvironmentVariableW(L"NO_COLOR", nullptr, 0) &&
                 SetConsoleMode(h, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);
    if (color)
        print("\x1b[40;95m");
    print("====================================================\n                 CENTERRA PROTECT X\n");
    if (color)
        print("\x1b[97m");
    print("     Software Protection and Integrity "
          "Framework\n====================================================\n");
    if (color) {
        print("\x1b[0m");
        SetConsoleMode(h, mode);
    }
}
static Json run(std::string cmd, Options o) {
    if (cmd.starts_with("exe "))
        return executable_command(cmd, o);
    auto only = [&](std::initializer_list<std::string_view> names) {
        for (auto &[k, v] : o)
            require(std::find(names.begin(), names.end(), k) != names.end(), Code::usage,
                    "Unexpected option");
    };
    auto arg = [&](std::string k) {
        require(o.contains(k), Code::usage, "Missing " + k);
        return o.at(k);
    };
    auto path = [&](std::string k) { return path_of(arg(k)); };
    auto keys = [&] { return path("--keys"); };
    auto input = [&] { return read_file(path("--input")); };
    if (cmd == "license issue" || cmd == "license verify") {
        auto product = arg("--product");
        auto feature = arg("--feature");
        auto time = std::time(nullptr);
        require(time > 0 && time < UINT32_MAX, Code::policy, "Unsupported clock");
        auto now = static_cast<uint32_t>(time);
        bool create = cmd == "license issue";
        if (create)
            only({"--product", "--feature", "--id", "--expires", "--keys", "--output"});
        else
            only({"--product", "--feature", "--input", "--keys"});
        auto data =
            create ? issue({product, arg("--id"), now, number(parse(arg("--expires"))), 0, {feature}},
                           *signing(keys(), "license"))
                   : input();
        auto l = authorize(data, trusted(keys(), "license"), product, now);
        require(l.allows(feature), Code::policy, "Feature unavailable");
        if (create)
            publish(path("--output"), data);
        return {{"message", "License and entitlement verified"}, {"expires", l.expires}};
    }
    if (cmd == "update pack" || cmd == "update verify" || cmd == "update install") {
        auto product = arg("--product");
        auto trust = trusted(keys(), "update");
        auto floor = number(parse(arg("--floor")), 0);
        if (cmd == "update install") {
            only({"--product", "--keys", "--input", "--floor", "--root"});
            install(input(), path("--root"), trust, product, floor);
            return {{"message", "Verified data update committed"}};
        }
        bool create = cmd == "update pack";
        if (create)
            only({"--product", "--keys", "--input", "--output", "--floor", "--version"});
        else
            only({"--product", "--keys", "--input", "--floor"});
        auto data = create ? make_update({product, number(parse(arg("--version"))), floor, input()},
                                         *signing(keys(), "update"))
                           : input();
        auto u = verify_update(data, trust, product, floor);
        if (create)
            publish(path("--output"), data);
        return {{"message", "Update metadata and payload verified"}, {"version", u.version}};
    }
    if (cmd == "code-sign") {
        only({"--input", "--output", "--keys"});
        auto raw = input();
        vm::Program checked(vm::decode(raw));
        auto data = signed_package(Role::code, raw, *signing(keys(), "code"));
        vm::Program::open(data, trusted(keys(), "code"));
        publish(path("--output"), data);
        return {{"message", "Verified and signed VM module"}};
    }
    if (cmd == "keygen") {
        only({"--keys"});
        Stage stage(keys());
        for (auto &[name, role] : roles) {
            auto data = create_key(role);
            auto s = local_signer(data, role);
            publish(stage.path / (name + ".dpapi"), data);
            publish(stage.path / (name + ".pub"), s->public_key());
        }
        stage.commit();
        return {{"message", "Created user-bound development keys"}};
    }
    if (cmd == "vault pack" || cmd == "vault verify") {
        bool pack_it = cmd == "vault pack";
        if (pack_it)
            only({"--keys", "--input", "--output"});
        else
            only({"--keys", "--input"});
        auto data = pack_it ? pack(path("--input"), *signing(keys(), "vault")) : input();
        Vault v(data, trusted(keys(), "vault"));
        v.verify_all();
        if (pack_it)
            publish(path("--output"), data);
        return {{"message", "Vault verified"}, {"resources", v.count()}};
    }
    if (cmd == "manifest verify") {
        only({"--keys", "--input", "--product", "--floor"});
        auto r = open_release(input(), trusted(keys(), "release"), path("--input").parent_path(),
                              arg("--product"), number(parse(arg("--floor"))));
        return {{"message", "Manifest and component hashes verified"}, {"version", r.version}};
    }
    if (cmd == "audit" || cmd == "protect") {
        only({"--config", "--preset", "--resources", "--output", "--dry-run", "--keys"});
        auto override_path = [&](std::string k) {
            return o.contains(k) ? path_of(o.at(k)) : fs::path{};
        };
        auto project = load(path_of(arg("--config")), o["--preset"], override_path("--resources"),
                            override_path("--output"));
        if (cmd == "protect" && !o.contains("--dry-run")) {
            require(project.preset == "light" && !project.config.contains("functionProtection"),
                    Code::policy, "Unsupported release requirements. Planning only");
            return package(project, keys());
        }
        return {{"message", "Configuration and paths validated for planning only"},
                {"project", project.config["project"]},
                {"preset", project.preset},
                {"requirements", project.requirements},
                {"published", false}};
    }
    only({});
    if (cmd == "--version")
        return {{"message", "Centerra Protect X 0.2.0"}};
    if (cmd == "doctor")
        return {{"message", "Windows x64 toolchain build"},
                {"msvc", _MSC_FULL_VER},
                {"pointerBits", 8 * sizeof(void *)},
                {"utf8Console", terminal(STD_OUTPUT_HANDLE)}};
    if (cmd == "--help")
        return {{"message",
                 R"(centerra exe sign --input APP.exe --cert THUMBPRINT [--output NEW.exe]
centerra exe verify --input APP.exe [--cert THUMBPRINT]
centerra exe seal --input APP.exe [--keys DIR]
centerra exe check --input APP.exe [--keys DIR]
centerra audit | protect --config FILE [--dry-run] [--preset NAME] [--resources DIR] [--output DIR] [--keys DIR]
centerra keygen --keys NEW_DIR
centerra vault pack --keys DIR --input DIR --output FILE
centerra vault verify --keys DIR --input FILE
centerra manifest verify --keys DIR --input FILE --product ID --floor N
centerra code-sign --keys DIR --input RAW --output FILE
centerra license issue --keys DIR --product ID --feature NAME --id ID --expires UNIX --output FILE
centerra license verify --keys DIR --product ID --feature NAME --input FILE
centerra update pack --keys DIR --product ID --version N --floor N --input DATA --output FILE
centerra update verify | install --keys DIR --product ID --floor N --input FILE [--root DIR]
centerra doctor | --version | --help
Append --json for machine output.
Presets: light medium high enterprise maximum. Only Light asset packaging can publish.)"}};
    throw Error(Code::usage, "Unknown command. Try --help");
}
static std::string menu_path() {
    auto path = prompt("EXE path [Enter to browse]  ");
    if (path.empty())
        return select_executable();
    if (path.size() >= 2 &&
        ((path.front() == '"' && path.back() == '"') || (path.front() == '\'' && path.back() == '\'')))
        path = path.substr(1, path.size() - 2);
    return path;
}
static void menu(std::string &cmd, Options &opts, const std::string &dropped) {
    banner();
    print("\n  STANDALONE EXE\n"
          "  [1] Sign a new EXE with my Windows certificate\n"
          "  [2] Verify an embedded Windows signature\n"
          "  [3] Create a separate .cpxsig integrity file\n"
          "  [4] Check an EXE against its .cpxsig file\n"
          "\n  PROJECT\n  [5] Project presets and assets (JSON)\n\n"
          "  Signing detects changes. It does not hide code.\n\n");
    auto action = prompt("Select [1-5]  ");
    require(action.size() == 1 && action[0] >= '1' && action[0] <= '5', Code::usage,
            "Invalid selection");
    if (action != "5") {
        static const char *names[] = {"exe sign", "exe verify", "exe seal", "exe check"};
        cmd = names[action[0] - '1'];
        opts["--input"] = dropped.empty() ? menu_path() : dropped;
        if (action == "1") {
            print("  Uses Current User > Personal. The new copy ends in .signed.exe.\n"
                  "  No timestamp. Without a signing certificate, use option 3.\n");
            opts["--cert"] = prompt("Certificate thumbprint (40 hex digits)  ");
        } else if (action == "3") {
            print("  Saves a local signing key under %LOCALAPPDATA% on first use.\n");
        }
        return;
    }
    print("  [1] Light\n  [2] Medium\n  [3] High\n  [4] Enterprise\n  [5] Maximum Security\n");
    auto s = prompt("Plan preset [1-5]  ");
    require(s.size() == 1 && s[0] >= '1' && s[0] <= '5', Code::usage, "Invalid selection");
    opts["--preset"] = presets[s[0] - '1'];
    opts["--config"] = prompt("Project JSON  ");
    for (auto k : {"--resources", "--output"}) {
        auto v = prompt(std::string(k) + " [Enter for config]  ");
        if (!v.empty())
            opts[k] = v;
    }
    cmd = "protect";
    if (s == "1") {
        auto dir = prompt("Development keys directory [Enter for plan only]  ");
        if (!dir.empty())
            opts["--keys"] = dir;
    }
    if (!opts.contains("--keys"))
        opts["--dry-run"] = "1";
}
static int execute_cli(int argc, wchar_t **argv, bool interactive) {
    bool machine = false;
    for (int i = 1; i < argc; ++i)
        machine |= std::wstring_view(argv[i]) == L"--json";
    try {
        std::string cmd;
        Options opts;
        if (interactive) {
            menu(cmd, opts, argc == 2 ? utf8(argv[1]) : "");
        } else {
            cmd = argc > 1 ? utf8(argv[1]) : "--help";
            bool jsonSeen = false;
            int start = 2;
            if (argc > 2 && (cmd == "vault" || cmd == "manifest" || cmd == "license" ||
                             cmd == "update" || cmd == "exe")) {
                cmd += " " + utf8(argv[2]);
                ++start;
            }
            for (int i = start; i < argc; ++i) {
                auto key = utf8(argv[i]);
                if (key == "--json") {
                    require(!jsonSeen, Code::usage, "Repeated --json");
                    jsonSeen = true;
                    continue;
                }
                require(key.starts_with("--") && !opts.contains(key), Code::usage,
                        "Unexpected or repeated argument");
                if (key == "--dry-run")
                    opts[key] = "1";
                else {
                    require(++i < argc && argv[i][0] && !std::wstring_view(argv[i]).starts_with(L"--"),
                            Code::usage, "Expected option value");
                    opts[key] = utf8(argv[i]);
                }
            }
        }
        auto result = run(cmd, opts);
        result["ok"] = true;
        if (machine)
            print(result.dump() + "\n");
        else {
            print("[OK] " + result.at("message").get<std::string>() + "\n");
            result.erase("message");
            result.erase("ok");
            if (!result.empty())
                print(result.dump(2) + "\n");
        }
        return 0;
    } catch (...) {
        int code = 9;
        std::string why = "Unexpected failure";
        try {
            throw;
        } catch (const Error &e) {
            code = static_cast<int>(e.code);
            why = e.what();
        } catch (const fs::filesystem_error &) {
            code = 4;
            why = "Filesystem access failed";
        } catch (...) {
        }
        print(machine ? Json{{"ok", false}, {"code", code}, {"message", why}}.dump() + "\n"
                      : "[ERROR " + std::to_string(code) + "] " + why + "\n");
        return code;
    }
}
int wmain(int argc, wchar_t **argv) {
    bool interactive =
        (argc == 1 || (argc == 2 && _wcsicmp(fs::path(argv[1]).extension().c_str(), L".exe") == 0)) &&
        terminal(STD_INPUT_HANDLE) && terminal(STD_OUTPUT_HANDLE);
    auto status = execute_cli(argc, argv, interactive);
    DWORD process = 0;
    if (interactive && GetConsoleProcessList(&process, 1) == 1) {
        try {
            prompt("\nPress Enter to close  ");
        } catch (const Error &) {
        }
    }
    return status;
}
