# Centerra Protect X · 0.2.0 development status

## Standalone EXE workflow

- [x] The first four menu actions accept standalone EXEs without project JSON. See [EXE instructions](docs/exe.md) for the equivalent commands. Input is capped at 64 MiB.
- [x] Detached signatures use a dedicated local key and a separate .cpxsig file. Tests cover modification, renaming, wrong keys, signature damage, malformed inputs, overwrite refusal and Unicode paths.
- [x] Verified an existing SDK executable through the interactive console and checked its signing certificate thumbprint. Verified that the wrong thumbprint fails. The CLI rejects unsigned EXEs during Authenticode verification.
- [x] The signing path stages a fresh copy and invokes the installed SDK SignTool. The missing-certificate failure test leaves the original untouched and publishes nothing.
- [ ] Signing with an actual private code-signing certificate and exercising the native Browse dialog remain untested. Timestamping is unavailable. This workflow provides integrity checks only. There is no binary virtualization or automatic launch enforcement.
- [x] MSVC analysis generated 13 empty SDK and CLI defect reports. See out/exe-analysis.log.
- [x] Ran `./tools/ci.ps1 -Sanitize` with the MSVC x64 tools on PATH. All 19 tests passed in each build. Release took 4.46 s, Debug 4.50 s, RelWithDebInfo 4.58 s and ASan 6.67 s. See out/exe-matrix.log. A separate public-key-only verifier also accepted the original EXE and signature.

**Release decision — development only.** No production build or independent security assessment. Local work spans all thirteen stages. The final commercial acceptance criteria remain open. The [original specification](docs/requirements.txt) preserves the complete backlog. The working [architecture](docs/architecture.md), [threat model](THREAT_MODEL.md) and [review](SECURITY.md) describe boundaries.

## Implemented and exercised locally

- [x] 1. MSVC x64 project, console and automation CLI, diagnostics, five cumulative plan presets, strict v1 configuration and path checks. Only Light asset packaging can publish through protect.
- [x] 2. CNG RNG, SHA-256/384, AES-256-GCM, HKDF-SHA-256 and ECDSA P-256. Hash, AES and HKDF known answers, signature round trips and negative tests.
- [x] 3. Ephemeral signing, local user DPAPI storage, role separation, key IDs, multi-pin SDK trust and revocation. Missing storage key rejection.
- [x] 4. Signed resource vault, per-entry GCM, optional bounded XPRESS, metadata validation, lazy retrieval, bounded cache and string assets.
- [x] 5. Signed release manifest, hashes, product and floor checks, verified snapshots and negative Authenticode test.
- [x] 6. Explicit libclang scanner, Clang identities, ownership rules, policy overrides and separate eligible and total coverage. Standalone Python tool.
- [x] 7. VM codec, verifier, deterministic integer core, host allowlist, budget checks, signed packages, static C++ library and C runtime DLL entry point.
- [x] 8. Automatic lowering of a restricted unsigned expression subset into signed SDK wrappers. Two translation units, 3 eligible of 11 discovered, all 3 generated and compared to native expressions for 10,003 inputs each. Eight native. See [coverage](docs/coverage.json).
- [x] 9. Development license issuance, verification, expiry, offline cutoff, product, feature and revocation checks.
- [x] 10. Signed single-data updates, version floors, exclusive installation, fixed paths, staged verification and recovery. Simulated interruptions before commit.
- [x] 11. Regression, CLI, malformed input and deterministic mutation tests, four build variants, static analysis and mitigation inspection.
- [x] 12. Local Release [measurements](docs/benchmarks.json). Deferred error string construction after initial benchmark. Tiny mix took 64.2 ns per VM call initially and 12.8 ns in the later run. Native reference took 0.63 ns in that run. The comparison is workload-specific. Keep tight arithmetic loops native when latency matters.
- [x] 13. CMake installation and consumer integration, local build matrix, unsigned development bundle tooling, dependency ledger and operator documentation.

## Outstanding gates by stage

- [ ] 1. Full pipeline configuration, migration, expanded doctor, interactive console testing, structured event stream and integrated compiler commands. Automation currently provides JSON results and compiler reports.
- [ ] 2–3. Independent cryptographic review, signature reference vectors and failure injection, server key delivery, provider lifecycle and enforcement, hardware provisioning and production trust separation. Real KSP and TPM signing paths untested. No ECDH protocol in this version. Vault access requires local DPAPI.
- [ ] 4–5. Cross-machine key distribution, richer resource metadata, concurrent stress, full application manifest pipeline, positive end-to-end certificate signing and startup integration. The caller must consume verified buffers.
- [ ] 6–8. Compilation-database support, per-target defines and includes, generated and template coverage, broader proven lowering, automatic differential testing of customer functions and per-function performance gates. Only the fixture has been checked for native equivalence.
- [ ] 9. Online licensing, device binding, grace and renewal services, authenticated revocation distribution and rollback-resistant time.
- [ ] 10. Multi-file deployment, durable independently trusted version floors, crash and power-loss testing, signed recovery workflow. No executable installation.
- [ ] 11. Sustained coverage-guided fuzzing and corpus management, external dependency audit, OS matrix including Windows 10, concurrency, interruption and malicious filesystem testing, independent review.
- [ ] 12. Representative application profiling, build overhead, peak memory per stage, per-function threshold enforcement, reporting across hardware.
- [ ] 13. End-to-end production build orchestration, enrollment of isolated signing authorities, independent approvals, certificate and timestamp validation, signed provenance and standard SBOM, reproducibility, clean-host deployment, recovery drills and final review. No distribution license selected.
- [ ] Medium through Maximum publication stays disabled until their entire gate sets can be verified. Do not reduce the configured baseline to work around rejection.

## Earlier 0.1.0 verification record

Windows x64, VS 2022 v143, MSVC 19.44.35230.0, SDK 10.0.26100.0. Incremental Release builds and CTest ran after each stage. The first parallel build stalled. Single-worker builds completed. /Z7 addressed compiler database failures and the dependency check now resolves from the source tree. These commands reproduce the final checks from an x64 developer shell.

```powershell
cmake --preset vs2022
cmake --build --preset Release -- /m:1 /nr:false
ctest --preset Release
./tools/ci.ps1 -Sanitize
cmake --preset vs2022 -B out/analyze -DCENTERRA_ANALYZE=ON -DBUILD_TESTING=OFF
cmake --build out/analyze --config Release --target centerra -- /m:1 /nr:false
python benchmarks/run.py out/vs2022/Release
cmake --install out/vs2022 --config Release --prefix out/verify-sdk
cmake -S examples/consumer -B out/consumer -G "Visual Studio 17 2022" -A x64 "-DCMAKE_PREFIX_PATH=$((Resolve-Path out/verify-sdk).Path)"
cmake --build out/consumer --config Release -- /m:1 /nr:false
```

|Matrix|Passed|CTest seconds|
|---|---:|---:|
|Release|18/18|3.95|
|Debug|18/18|4.22|
|RelWithDebInfo|18/18|4.03|
|RelWithDebInfo and AddressSanitizer|18/18|5.70|

Each pass includes 1,024 deterministic fuzz inputs plus directed parser cases. The 12 SDK and CLI MSVC code analysis reports were empty. A separate installed CMake consumer verified and read the 21-byte sample. Benchmark medians are from five runs plus 15 startup samples. The 64 KiB synthetic text asset is highly compressible. No external customers, production hardware or live services were tested.

A second checkout path passed all 18 Release tests. Two CNG implementation types now use named namespaces to avoid path-dependent RTTI. The Release CLI and runtime DLL matched byte-for-byte across the two paths on this host. The static SDK library hashes differed. Signed test wrappers and vaults deliberately use fresh keys. Full reproducibility remains open. Local test logs are in out/final-matrix.log and out/analyze.log. Development archives are generated with tools/bundle.py for the SDK and a separate source snapshot. The hashes are for checking downloads against a trusted copy.

## Next implementation step

Add compilation-database ingestion to functions/inventory.py. Normalize each authorized translation unit's working directory, language mode, includes and defines without executing arbitrary commands. Reject conflicting flags, missing ownership and compiler errors. Add a two-target fixture with different defines and require exact inventory parity before permitting generation. Then connect the staged compiler outputs to independently verified application manifests and release policy gates.
