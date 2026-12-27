# Integration and coverage

## Source build

The Python frontend uses libclang 18 with C++20, the project directory on the include path and no project defines. Supply a trusted, stable tree. Match these settings in the target or retain native compilation. It scans cpp, cc and cxx files beneath selected top-level directory/** roots. Header definitions inside the project can appear in inventory. System and external declarations are skipped. Tests, vendor, generated and excluded top-level directories remain outside transformation. Separate mixed trees before opting in. Classification does not discover license ownership. Nested third-party code under an approved source root is a developer responsibility.

Identity is SHA-256 over UTF-8 relative path, line feed and Clang USR, with an offset fallback for unnamed definitions. Review private mappings after moving files or changing Clang versions. Full template instantiation and implicit member coverage depends on libclang. The denominator is discovered definitions. Scan-only output counts no protection. Emission reports wrappers generated and signed. Deployment, runtime execution and binary hardening have separate tests.

Set defaultPolicy to automatic, native, verified_vm or required. Map an ID in overrides to an object with policy and a short identifier reason. Explicit exclusions use excluded. Unknown IDs fail. An unmet required or verified_vm policy exits 5 without committing output. For eligible coverage divide generated wrappers by eligible definitions. Total coverage uses every discovered definition. A zero denominator yields null.

Only standalone translation-unit free functions of the exact form `unsigned name(unsigned x) { return expression; }` are currently lowered. The single-line body may use x, decimal unsigned literals, parentheses, bitwise complement, addition, subtraction, multiplication, AND, OR and XOR. Intermediates must be unsigned int. Each intermediate or literal takes a new register. Reject register exhaustion and instructions beyond budget. Macro directives, includes, escapes, references, pointers, recursion, overload-dependent expressions, signed operations and side effects are unsupported for this transformation. No caller annotation is needed. Supported functions retain their signatures and use static, verified programs. Verification and allocation failures can throw on first use. Exclude code where this error behavior or instrumentation-induced header dependencies are unacceptable. Verified code is readable by the process.

## SDK

Use add_subdirectory on this repository and link Centerra::SDK, or install with `cmake --install out/vs2022 --config Release --prefix out/sdk` and use `find_package(Centerra CONFIG REQUIRED)` with CMAKE_PREFIX_PATH pointing to the installation. Match MSVC toolset, C++20, CRT and configuration. The static library supplies the C++ APIs. Link the DLL import library for the narrow C API in centerra/runtime.h. See examples/runtime.cpp. ABI and formats are experimental. Rebuild consumers on upgrade.

```cpp
#include <centerra/manifest.hpp>
#include <centerra/vault.hpp>
using namespace centerra;

std::shared_ptr<const Secret> greeting(const std::filesystem::path& dir,
                                       const Trust& releases, const Trust& resources) {
    auto snapshot = open_release(read_file(dir/"release.cpm"), releases, dir, "Example", 1);
    Vault vault(std::move(snapshot.components.at("assets.cpvault")), resources);
    return vault.get("greeting.txt");
}
```

Enroll a different authenticated public key in each Trust with enroll. The revoked set takes the returned lowercase hex ID. Pass immutable trust snapshots, never keys downloaded with packages. Call authorize with current epoch seconds and revoked license IDs before allows. Use Program::open for signed bytecode. The raw module constructor is for trusted build-time compilation and testing. It still verifies instructions. Use recover for installed data. Consume the returned snapshots directly.

View and Reader borrow storage. authenticate returns a borrowed subspan. Do not retain it beyond the input lifetime. Release and Update own their buffers. Do not modify verified snapshots. Secret is move-only. A shared resource remains valid after vault destruction until the last reference drops. Vault reads serialize cache access. Concurrent Program runs use separate frames. Host callbacks must be bounded, deterministic and safe for concurrent use. Freeze trust maps during reads. Serialize provider changes and filesystem writes. One process must own the build directories.

Catch centerra::Error and inspect code. Filesystem, allocation, callback or standard exceptions can also propagate. Deny access on any failure. The C entry point catches exceptions, returns a status and writes the result only on success. Callers must supply valid buffers. Never throw through a C callback.
