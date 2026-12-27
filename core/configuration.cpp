#include <centerra/configuration.hpp>
#include <windows.h>
#include <centerra/wire.hpp>
#include <set>
#include <regex>

namespace centerra {
std::string utf8(const fs::path &p) {
    auto s = p.u8string();
    return {s.begin(), s.end()};
}
fs::path path_of(const std::string &s) {
    require(!s.empty() && s.size() <= 4096 && s.find('\0') == s.npos, Code::config, "Invalid path");
    return fs::path(std::u8string(s.begin(), s.end()));
}
Json parse(std::string_view text) {
    require(text.size() <= 1048576 && text.find('\0') == text.npos, Code::malformed,
            "Invalid JSON size or NUL");
    std::vector<std::set<std::string>> seen;
    size_t nodes = 0;
    try {
        return Json::parse(text, [&](int d, Json::parse_event_t e, Json &v) {
            using Event = Json::parse_event_t;
            require(d <= 16 && ++nodes <= 32768, Code::malformed, "JSON limit exceeded");
            if (e == Event::object_start)
                seen.emplace_back();
            if (e == Event::object_end)
                seen.pop_back();
            if (e == Event::key)
                require(seen.back().insert(v.get<std::string>()).second, Code::malformed,
                        "Duplicate JSON key");
            return true;
        });
    } catch (const Json::exception &) {
        throw Error(Code::malformed, "Invalid JSON encoding or syntax");
    }
}
void fields(const Json &j, std::initializer_list<std::string_view> keys) {
    require(j.is_object(), Code::config, "Expected object");
    for (auto it = j.begin(); it != j.end(); ++it)
        require(std::find(keys.begin(), keys.end(), it.key()) != keys.end(), Code::config,
                "Unknown field. Check schema version");
}
std::string identifier(const Json &j) {
    static const std::regex id("[a-zA-Z0-9][a-zA-Z0-9_.-]{0,95}");
    require(j.is_string() && std::regex_match(j.get_ref<const std::string &>(), id), Code::config,
            "Invalid identifier");
    return j.get<std::string>();
}
uint32_t number(const Json &j, uint32_t min, uint32_t max) {
    require(j.is_number_unsigned() && j.get<uint64_t>() >= min && j.get<uint64_t>() <= max, Code::config,
            "Expected unsigned integer in range");
    return j.get<uint32_t>();
}
void safe_path(const fs::path &p, bool fresh) {
    auto root = p.root_path();
    require(p.is_absolute() && p.root_name().native().size() == 2 && p != root, Code::io,
            "Expected local drive path");
    static const std::wregex device(
        LR"((con|prn|aux|nul|com[0-9¹²³]|lpt[0-9¹²³]|conin\$|conout\$) *(\..*)?)", std::regex::icase);
    for (const auto &part : p.relative_path()) {
        auto n = part.native();
        require(!n.empty() && n.back() != L'.' && n.back() != L' ' &&
                    n.find_first_of(L":*?\"<>|") == n.npos &&
                    std::none_of(n.begin(), n.end(), [](wchar_t c) { return c < 32; }) &&
                    !std::regex_match(n, device),
                Code::io, "Unsafe path component");
        root /= part;
        auto a = GetFileAttributesW(root.c_str());
        if (fresh && root == p) {
            require(a == INVALID_FILE_ATTRIBUTES && GetLastError() == ERROR_FILE_NOT_FOUND, Code::io,
                    "Output must be new with an existing parent");
        } else
            require(a != INVALID_FILE_ATTRIBUTES && !(a & FILE_ATTRIBUTE_REPARSE_POINT), Code::io,
                    "Missing, inaccessible or redirected path");
    }
}
static size_t rank(std::string_view s) {
    auto i = std::find(std::begin(presets), std::end(presets), s);
    require(i != std::end(presets), Code::config, "Unknown preset");
    return static_cast<size_t>(i - std::begin(presets));
}
static void policy(const Json &v) {
    require(v == "automatic" || v == "native" || v == "verified_vm" || v == "required" ||
                v == "excluded",
            Code::config, "Unknown function policy");
}
Project load(const fs::path &file, std::string selected, fs::path assets, fs::path output) try {
    auto path = fs::absolute(file).lexically_normal();
    safe_path(path);
    auto data = read_file(path, 1048576);
    auto j = parse(std::string(data.begin(), data.end()));
    fields(j, {"schema", "project", "preset", "mode", "resources", "output", "release", "build",
               "functionProtection", "security", "budget"});
    number(j.at("schema"), 1, 1);
    identifier(j.at("project"));
    identifier(j.at("build"));
    number(j.at("release"));
    require(j.at("mode") == "development", Code::policy,
            "Only development builds are available. Production signing is not enrolled");
    auto baseline = j.at("preset").get<std::string>();
    if (selected.empty())
        selected = baseline;
    auto level = rank(selected);
    require(level >= rank(baseline), Code::policy, "Preset downgrade refused");
    Json requirements = Json::array();
    static const std::vector<std::vector<std::string>> gates = {
        {"signedManifest", "authenticatedAssets", "compilerMitigations", "privateSymbols"},
        {"verifiedBytecode", "boundedCompression", "runtimeIntegrity", "resourceCache"},
        {"hardwareKeys", "licenses", "signedUpdates", "rollback", "reproducibleBuild",
         "functionCoverage"},
        {"centralSigning", "approvals", "HSM", "revocation", "provenance", "dependencyAudit",
         "trustDomains"},
        {"independentAuthorities", "strictCoverage", "continuousFuzzing", "recovery", "shortLivedGrants",
         "multiStageApproval"}};
    for (size_t i = 0; i <= level; ++i)
        for (const auto &g : gates[i])
            requirements.push_back(g);
    if (j.contains("security")) {
        const auto &s = j.at("security");
        fields(s, {"signedManifests", "authenticatedResources", "verifiedBytecode", "secureBuild",
                   "failClosed"});
        for (const auto &v : s)
            require(v == true, Code::policy, "Security controls cannot be disabled");
        if (s.contains("verifiedBytecode"))
            require(level >= 1, Code::policy, "Verified bytecode requires Medium or higher");
    }
    if (j.contains("budget")) {
        require(j.contains("functionProtection"), Code::config, "Budget requires function integration");
        number(j.at("budget"), 1, 1000000);
    }
    if (j.contains("functionProtection")) {
        const auto &f = j.at("functionProtection");
        fields(f, {"defaultPolicy", "include", "exclude", "overrides"});
        policy(f.at("defaultPolicy"));
        require(f.at("defaultPolicy") != "excluded", Code::config, "Exclude by explicit rule");
        for (auto key : {"include", "exclude"}) {
            auto &a = f.at(key);
            require(a.is_array() && a.size() <= 64 && (key == std::string_view("exclude") || !a.empty()),
                    Code::config, "Invalid source list");
            for (auto &v : a)
                require(v.is_string() && std::regex_match(v.get_ref<const std::string &>(),
                                                          std::regex("[a-zA-Z0-9_-]{1,64}/\\*\\*")),
                        Code::config, "Use directory/** patterns");
        }
        auto &o = f.at("overrides");
        require(o.is_object(), Code::config, "Expected overrides object");
        for (auto it = o.begin(); it != o.end(); ++it) {
            require(std::regex_match(it.key(), std::regex("[0-9a-f]{64}")), Code::config,
                    "Expected function identity");
            fields(*it, {"policy", "reason"});
            policy(it->at("policy"));
            identifier(it->at("reason"));
        }
    }
    auto base = path.parent_path();
    auto resolve = [&](const char *key, fs::path p) {
        auto value = path_of(j.at(key).get<std::string>());
        require(!value.has_root_path() &&
                    std::find(value.begin(), value.end(), fs::path("..")) == value.end(),
                Code::config, "Use project-relative paths without traversal");
        if (p.empty())
            p = value;
        require(!p.has_root_path() && std::find(p.begin(), p.end(), fs::path("..")) == p.end(), Code::io,
                "Invalid override");
        return (base / p).lexically_normal();
    };
    assets = resolve("resources", assets);
    output = resolve("output", output);
    safe_path(assets);
    safe_path(output, true);
    require(fs::is_directory(assets) && assets != base, Code::io,
            "Expected dedicated resource directory");
    for (auto parent = output.parent_path(); parent.has_relative_path(); parent = parent.parent_path())
        require(!fs::equivalent(parent, assets), Code::io, "Output inside assets refused");
    return {j, base, assets, output, selected, requirements};
} catch (const Json::exception &) {
    throw Error(Code::config, "Missing or mistyped project field. See examples/project.json");
}
} // namespace centerra
