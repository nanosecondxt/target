#include <centerra/configuration.hpp>
#include <centerra/vm.hpp>
#include <centerra/vault.hpp>
#include <centerra/manifest.hpp>
#include <centerra/update.hpp>
#include <centerra/license.hpp>
#include <chrono>
#include <iostream>
#include <windows.h>
#include <psapi.h>
using namespace centerra;
namespace {
volatile uint32_t sink;
template <class F> double ns(uint32_t n, F operation) {
    auto start = std::chrono::steady_clock::now();
    for (uint32_t i = 0; i < n; ++i)
        sink = static_cast<uint32_t>(operation(i));
    return std::chrono::duration<double, std::nano>(std::chrono::steady_clock::now() - start).count() /
           n;
}
__declspec(noinline) uint32_t native(uint32_t x) { return (x * 33u) ^ 17u; }
} // namespace
int main() try {
    using enum vm::Op;
    vm::Program p({{{constant, 1, 0, 0, 33},
                    {mul, 2, 0, 1},
                    {constant, 3, 0, 0, 17},
                    {bxor, 4, 2, 3},
                    {ret, 0, 4}}});
    Json result;
    double a = ns(200000, [](auto i) { return native(i); });
    double b = ns(200000, [&](auto i) { return p.run(i); });
    result["mix"] = {{"nativeNs", a}, {"vmNs", b}, {"ratio", b / a}, {"iterations", 200000}};
    auto s = ephemeral();
    Trust t;
    t.enroll(s->public_key());
    Stage root(fs::temp_directory_path() / hex(random_bytes(16)));
    publish(root.path / "file.txt", Bytes(65536, 97));
    auto vault = pack(root.path, *s);
    result["vaultBytes"] = vault.size();
    result["inputBytes"] = 65536;
    result["packNs"] = ns(25, [&](auto) { return pack(root.path, *s).size(); });
    result["packRawNs"] = ns(25, [&](auto) { return pack(root.path, *s, false).size(); });
    result["verifyAndLoadNs"] =
        ns(100, [&](auto) { return Vault(vault, t).get("file.txt")->view().size(); });
    Vault v(vault, t);
    v.verify_all();
    result["cachedLookupNs"] = ns(10000, [&](auto) { return v.get("file.txt")->view().size(); });
    auto m = manifest({"Example", "local", 1, {{"file.txt", Bytes(65536, 97)}}}, *s);
    result["manifestNs"] =
        ns(100, [&](auto) { return open_release(m, t, root.path, "Example", 1).version; });
    auto update = make_update({"Example", 2, 1, vault}, *s);
    result["updateNs"] =
        ns(100, [&](auto) { return verify_update(update, t, "Example", 1).payload.size(); });
    auto lic = issue({"Example", "id", 1, 100, 0, {"pro"}}, *s);
    result["licenseNs"] = ns(100, [&](auto) { return authorize(lic, t, "Example", 2).allows("pro"); });
    PROCESS_MEMORY_COUNTERS counters{};
    require(GetProcessMemoryInfo(GetCurrentProcess(), &counters, sizeof(counters)) != 0, Code::internal,
            "No process metrics");
    result["peakWorkingSet"] = counters.PeakWorkingSetSize;
    std::cout << result.dump(2) << '\n';
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what();
    return 1;
}
