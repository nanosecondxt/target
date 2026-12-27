# Security review and release boundaries

Development only. Do not entrust production keys, customer assets or access decisions to this build. No external review, production signing service or hardware enrollment is claimed. Report security findings privately to the project owner. Provide a minimal synthetic fixture, version, expected failure and toolchain. Remove keys and identifying data.

## Engineering review

|Area|What was checked|Residual risk or next gate|
|---|---|---|
|Memory and arithmetic|Checked wire slices, allocation ceilings, signed length validation, register initialization, ASan, failure cleanup|Run sustained coverage-guided fuzzing, low-memory and concurrency stress. Expand static analysis to additional toolchains. Limits apply per operation, not globally.|
|Cryptography|CNG known answers, wrong keys, role checks, tampering, HKDF context, per-vault random key and ordinal nonce, secure wiping of key and plaintext buffers|Independent cryptographic review required. DPAPI is user-bound. Copies in process, page file, crash dumps and provider memory may persist. Never call internal encryption with reused inputs.|
|Files and recovery|No automatic replacement, new sibling staging, reparse path checks, bounded snapshots, isolated test install roots, interruption simulations|Parent directories must be ACL-protected and stable. Hostile path races and sudden power loss need validation. Authenticode verification is path-based and uses cached revocation information. Use --cert to pin a specific signing certificate.|
|Compiler and VM|Explicit scope, subset rejection, native equivalence fixtures, typed register checks, bounded execution|Only the fixture subset is tested. Audit generated code, ABI, flags, timing and callbacks per application. Client code can be inspected or patched.|
|Authorization|Externally pinned trust, signed products, feature and time checks, revoked IDs, release floors|Caller supplies revocation and trusted time. Client admins can alter clocks, local state or verification code. Put high-value checks on trusted servers.|
|Supply chain|Header pin, hashed wheel, local test matrix, binary mitigation checks, development inventory|Review dependencies, compiler provenance, independent rebuilds, signing approvals and tooling access before distribution.|
|Privacy|No network telemetry. Error output avoids raw key material and configuration content.|Function reports, paths, symbols, mappings and test logs can identify developers or reveal source structure. Store privately.|

## Windows controls

All project targets compile with MSVC /GS, /sdl, /W4, /permissive-, /guard:cf and C++20. Linked images request /guard:cf, /DYNAMICBASE, /HIGHENTROPYVA, /NXCOMPAT, /CETCOMPAT, /INCREMENTAL:NO and /Brepro. Static libraries rely on final consumer link settings. Runtime enforcement depends on OS and hardware. Compatibility flags alone do not establish enforcement. The mitigation test inspects the CLI, runtime DLL and generated example using dumpbin. The build keeps private debug information in object files and build-tree symbols. The default bundle installs Release only.

## Reference contracts

The implementation follows Microsoft's [authenticated mode interface](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/ns-bcrypt-bcrypt_authenticated_cipher_mode_info), [CNG key derivation](https://learn.microsoft.com/en-us/windows/win32/api/bcrypt/nf-bcrypt-bcryptkeyderivation), [DPAPI protection scope](https://learn.microsoft.com/en-us/windows/win32/api/dpapi/nf-dpapi-cryptprotectdata) and [Control Flow Guard settings](https://learn.microsoft.com/en-us/cpp/build/reference/guard-enable-control-flow-guard?view=msvc-170).
