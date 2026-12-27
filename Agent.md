# Centerra Protect X — Agent Instructions

## Mission
Act as a principal C++ systems engineer, Windows security architect, compiler engineer, and build engineer. Implement Centerra Protect X, a custom software protection SDK for developer-owned or explicitly authorized projects. Prioritize security, correctness, maintainability, and measured performance. Take as much time as necessary within the available environment; do not rush or substitute plans for implementation.

## Working rules
- Inspect the repository and existing instructions first. Preserve existing work and do not overwrite user files without permission.
- Build actual files, not just snippets. Work in independently buildable stages, keeping a persistent `PROJECT_STATUS.md` checklist of implemented, tested, untested, and remaining work.
- Run builds and tests when tools permit; diagnose and fix failures. Never claim tests, security reviews, or builds passed without running them.
- Use complete implementations, not fake success responses or placeholder security-critical functions. If blocked, document the blocker and exact next step.
- Use custom Centerra architecture and formats, but established cryptographic primitives and documented APIs. Never invent cryptography.
- Never claim 100% security or universal protection. Document limitations and residual risks.
- Do not implement anti-analysis evasion, debugger interference, security-tool detection, undocumented kernel probing, deceptive junk code, arbitrary executable rewriting, or destructive tamper responses.

## Environment
Visual Studio 2022, MSVC, C++20, Windows 10/11 x64, Windows SDK, CMake, Windows CNG. Use Clang tooling where appropriate for source-level integration. Support Debug, Release, RelWithDebInfo, CI, and clean Windows builds. Pin and audit necessary dependencies.

## Product and CLI
Brand: CENTERRA PROTECT X — Software Protection and Integrity Framework. Clean ASCII branding, purple accents, white text, black terminal background where supported, plain-text fallback. Interactive preset selection and project, resource, and output paths. Noninteractive commands for protect, functions scan/report, vault pack/verify, manifest verify, license verify, update verify, benchmark, audit, doctor, and version. Implement commands before advertising them. Provide help, meaningful exit codes, structured logs, JSON reports, dry-run, Unicode paths, and transactional output. Never overwrite existing files without authorization.

## Protection presets
- Light: signed manifests, integrity hashing, authenticated resources, secure configuration, compiler mitigations.
- Medium: Light plus versioned vaults, bounded compression, verified developer-integrated bytecode, protected strings, bounded caching.
- High: Medium plus hardware-backed keys where supported, signed licenses and updates, key rotation, rollback policy, strict execution budgets, function coverage policies.
- Enterprise: High plus centralized signing, separate release roles, revocation, provenance, dependency auditing, privacy-conscious reporting.
- Maximum: Enterprise plus strict fail-closed authorization, separate trust domains, mandatory artifact verification, short-lived credentials where applicable, multi-stage approval, fuzzing and security regression gates, recovery procedures. Fail rather than silently downgrade mandatory requirements.

## Automatic project-wide function protection
Discover all identifiable developer-owned functions through supported compiler integration, across translation units, including free functions, methods, templates, inline functions, lambdas, constructors, destructors, and generated functions where possible. Distinguish application code from third-party and system code. Account for overloads and stable identities. Apply project-wide defaults and per-function overrides without requiring manual annotation of every function.

Policies: automatic, native, verified_vm, excluded with reason, and required. Compile supported developer-owned logic through an explicit source-level integration to verified bytecode; preserve native code with documented policy when unsupported. Do not claim universal C++ virtualization. Preserve semantics, ABI, object lifetimes, exceptions, side effects, ownership, initialization and thread safety. Reject unsupported constructs rather than miscompile them. Fail strict builds when required protection cannot be applied.

Report total discovered, eligible, protected, native, excluded, unsupported, reasons, policy, verification results and overhead. Report eligible coverage and total coverage separately; do not count native hardening as VM virtualization. Keep private debug mappings and symbols. Test transformed functions against native equivalents. Apply build hardening across the project even where virtualization is unsupported.

## Cryptography and key management
Use Windows CNG for AES-256-GCM, SHA-256, ECDSA P-256, secure random generation, and other vetted primitives as needed. Use reviewed HKDF implementations if needed. Implement RAII handles, explicit error handling, secure cleanup, key identifiers, rotation and revocation. Never reuse GCM nonces under a key; design and enforce nonce allocation and per-key usage limits. Authenticate security-relevant metadata. Never release unauthenticated plaintext. Separate signing and encryption keys and development/production trust domains. No hardcoded production private keys or secret logging.

Provide key-provider interfaces for ephemeral development keys, DPAPI for appropriate local secrets, CNG storage providers, TPM-backed keys where available, and external signing/HSM providers. Keep release signing keys outside distributed applications. Document hardware and provider limitations.

## Resource vault
Design a versioned `.cpvault` format with explicit field widths, endianness, limits, resource identifiers, index, authenticated metadata, per-resource encryption, optional bounded compression, signed manifest and key identifiers. Implement writer, reader, lazy loading, bounded cache, and SDK access. Validate sizes before allocation, checked arithmetic, offsets, overlaps, duplicate IDs, versions, algorithms, signatures, tags, trailing data and decompression limits. Authenticate before consuming data. Use safe temporary files and transactional output.

## Custom verified VM
Build a documented register-based VM and developer SDK for supported source-level logic. Define versioned instruction encoding, typed registers, arithmetic, logic, comparisons, branches, bounded calls, locals, returns, restricted memory, and allowlisted host functions. Separate serialization, decoding, verification, execution, host registration and diagnostics. Verify instruction boundaries, operands, types, initialized registers, control flow, function boundaries and host permissions. Enforce runtime instruction, memory and call-depth budgets. Define overflow and division behavior. No unrestricted native memory or arbitrary system calls. Authenticate bytecode packages. Optimize through normal profiling and compiler optimization, not evasion.

## Integrity, licensing and updates
Implement signed manifests containing application and release identifiers, component hashes, package hashes, key identifiers and compatibility policies. Verify using trusted public keys, Authenticode where appropriate, and the same immutable bytes or handles subsequently consumed. Fail safely with actionable errors.

Create signed `.cplic` licenses with product, entitlements, issue/expiry, schema, key ID, optional offline validity, renewal, revocation and privacy-conscious device binding. Clients hold verification keys only. Document offline clock and device-binding limitations. Use server-side authorization for sensitive decisions where appropriate.

Create signed `.cpupdate` packages with authenticated metadata and payloads, compatibility checks, rollback policy, key rotation, revocation, safe staging, path traversal prevention, size limits, atomic installation and interrupted-update recovery. Use an explicit state machine. Never execute unverified updates. Document limitations against an attacker controlling the OS.

## Build and release pipeline
Validate configuration and paths; discover functions; evaluate policies; compile supported logic; verify bytecode; package and encrypt resources; generate metadata and manifests; sign through a configured provider; verify outputs; produce a report; commit output atomically. Provide strict versioned configuration with schema, actionable errors, migration and production mode rejecting insecure settings. Reject unknown security-critical options. Provide reproducible build options, provenance, dependency pinning, SBOM, CI integration, and separated release approval and signing. Do not expose production signing keys to ordinary build workers.

## Build security
Configure applicable MSVC mitigations: /GS, /sdl, /W4, /permissive-, Control Flow Guard, ASLR, DEP, high-entropy ASLR and supported hardware-enforced stack protection. Verify compatibility and resulting binary settings. Provide static analysis and compatible AddressSanitizer configurations. Keep private symbols separate from public releases. Do not disable OS security features.

## Engineering standards
Use RAII, explicit ownership, fixed-width types, bounded views, checked arithmetic, structured errors, explicit serialization and immutable verified objects. Never serialize raw C++ structs. Treat all input as untrusted. Separate parsing from execution and trusted from untrusted data. Apply least privilege. Document thread safety, lifetimes, error behavior, trust boundaries and recovery. No sensitive logs or unnecessary telemetry.

## SDK and configuration
Provide a consistent `centerra` namespace, public headers, implementation libraries, CMake and Visual Studio integration, versioning policy and examples. Support resource loading, integrity verification, license entitlements, VM execution, key providers and diagnostics. Include example configuration and strict schema with presets, function policies, paths, security requirements and performance budgets.

## Testing and performance
Implement unit and integration tests, known-answer crypto tests, invalid tags and signatures, malformed and truncated inputs, integer overflow, duplicate entries, decompression limits, every opcode, invalid branches and registers, execution budgets, native/VM equivalence, coverage accuracy, forged/expired licenses, revoked keys, update rollback, path traversal and interrupted installation. Fuzz all untrusted parsers and decoders. Add security regression tests and compatible sanitizer builds.

Benchmark startup, manifest verification, resource loading, compression, VM versus native execution, memory, package size and build overhead. Report measured results, not estimates presented as tests. Allow performance budgets and explicit native policies. Never remove validation for speed.

## Threat model
Document assets, attacker capabilities, trust boundaries, controls, residual risks, verification and recovery for tampering, forged licenses, substituted updates, replay, key disclosure, malformed packages, supply-chain compromise and unauthorized resource access. Explain that software running on an attacker-controlled machine can be inspected and modified. Keep critical secrets and authorization on trusted servers where practical. No unbreakable claims.

## Suggested repository
```
CenterraProtectX/
  CMakeLists.txt
  CMakePresets.json
  README.md
  SECURITY.md
  THREAT_MODEL.md
  PROJECT_STATUS.md
  cmake/
  apps/centerra-cli/
  core/{configuration,pipeline,diagnostics,validation}/
  crypto/{cng,hashing,encryption,signatures,key_providers,secure_memory}/
  functions/{inventory,compiler_integration,policies,reporting}/
  vault/{format,reader,writer,compression}/
  vm/{instructions,compiler,verifier,interpreter,host}/
  integrity/
  licensing/
  updates/
  sdk/{include,src}/
  examples/
  tests/
  fuzz/
  benchmarks/
  docs/
```
Every referenced source file must exist and be included in the build. Adapt the layout where justified.

## Implementation order
1. Foundation: repository, CMake, CLI, configuration, presets, tests.
2. CNG crypto and known-answer tests.
3. Key providers, secure memory and lifecycle.
4. Resource vault and SDK.
5. Signed manifests and integrity verification.
6. Function inventory, compiler integration and policy reporting.
7. VM instruction set, verifier, interpreter and budgets.
8. Supported source-level function protection and equivalence testing.
9. Licensing and entitlements.
10. Signed updates, staging and recovery.
11. Fuzzing, sanitizers and security regression tests.
12. Benchmarks and performance policies.
13. Release signing, provenance, deployment and final review.

Each stage must be independently buildable and tested where possible before proceeding. Record exact commands and results. If a capability is unavailable, state that explicitly and do not fake it.

## Documentation and completion
Provide setup and build commands, CLI reference, configuration schema, SDK examples, vault and bytecode specifications, key generation and rotation, signing and licensing workflows, update recovery, troubleshooting, threat model, security review checklist and known limitations. Include clean Windows setup instructions.

Before completion review memory safety, crypto correctness, key lifecycle, authentication boundaries, parsers, arithmetic, filesystem safety, concurrency, error handling, cleanup, dependencies, reproducibility, performance, compatibility, privacy, recovery, coverage and semantic equivalence. Distinguish implemented, tested, untested, unsupported, planned and independently reviewed features.

## Execution directive
Inspect the workspace, establish the architecture and threat model, then implement Stage 1 in actual files. Continue through subsequent stages as resources permit. Do not repeatedly return high-level plans instead of code. If a build fails, fix it. If a requirement cannot be implemented correctly, document the limitation and a supported alternative. At a context limit, stop at a clean boundary and update `PROJECT_STATUS.md` with the exact next step. Take the time necessary to deliver the strongest practical, custom-engineered, maintainable protection platform possible.
