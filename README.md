# CENTERRA PROTECT X

Software Protection and Integrity Framework · Windows x64 · development 0.2.0

This repository contains a working development SDK and CLI. **Production and Maximum Security releases are blocked.** The CLI supports standalone EXE signatures and local asset packaging. Source transformation is a separate explicit build step. Read [status](PROJECT_STATUS.md), [security](SECURITY.md) and [the threat model](THREAT_MODEL.md) before integration.

## Start with an EXE

Open `out/vs2022/Release/centerra.exe` or drag your EXE onto it. Select a number and paste the path, or press Enter to browse. No project file is needed for choices 1 through 4. The input must be a local Windows application up to 64 MiB. Use an EXE that you own or have permission to sign.

|Choice|Result|
|---|---|
|1|A new `MyApp.signed.exe` with an embedded Windows signature, using your existing code-signing certificate. The original is preserved.|
|2|Windows Authenticode verification of an already signed EXE.|
|3|A detached `MyApp.exe.cpxsig` signature. No certificate required. Keep it beside the unchanged EXE.|
|4|Verify the EXE and its exact filename against the detached signature and your independently stored public key.|
|5|Project planning and asset packaging with JSON.|

These checks detect tampering when verification is performed. They do not virtualize instructions, hide code or automatically prevent launch. See [EXE instructions](docs/exe.md) for certificate requirements, trust and recovery.

## Build on Windows

Install Visual Studio 2022 Desktop development with C++, x64 MSVC v143, Windows SDK 10.0.26100 or compatible, CMake 3.25+, Python x64 3.10+, and optionally the MSVC AddressSanitizer component. Use Developer PowerShell for VS 2022 in the project root. Keep the repository on a local drive in a trusted, user-writable directory. Install the [pinned dependencies](docs/dependencies.md) into the ignored build tree.

```powershell
python -m pip install --no-deps --require-hashes --target out/tools -r functions/requirements.txt
cmake --preset vs2022
cmake --build --preset Release -- /m:1 /nr:false
ctest --preset Release
```

Open out/vs2022/CenterraProtectX.sln or use Visual Studio Open Folder and choose vs2022. Use Debug or RelWithDebInfo in place of Release for both build and test. Run `./tools/ci.ps1 -Sanitize` from an x64 developer shell for the four builds. If ASan cannot start, check that the x64 MSVC compiler binary directory containing clang_rt.asan_dynamic-x86_64.dll is on PATH. For static analysis configure a separate build with `cmake --preset vs2022 -B out/analyze -DCENTERRA_ANALYZE=ON` and build that directory. Tests require libclang. The SDK and CLI alone can be built with BUILD_TESTING=OFF.

## Try a local release

The following commands use new paths. Keep key directories outside source and asset trees. The sample output is examples/protected. For another run choose a new output name with --output and reuse the keys.

```powershell
$c = "./out/vs2022/Release/centerra.exe"
& $c doctor --json
& $c keygen --keys out/dev-keys
& $c protect --config examples/assets-only.json --preset maximum --dry-run --json
& $c protect --config examples/assets-only.json --keys out/dev-keys
& $c manifest verify --input examples/protected/release.cpm --product Example --floor 1 --keys out/dev-keys
& $c vault verify --input examples/protected/assets.cpvault --keys out/dev-keys
& $c vault pack --input examples/assets --output out/sample.cpvault --keys out/dev-keys
```

Choose option 5 for project mode. Enter a project file and optional project-relative paths. Light offers a keys directory to package assets. Press Enter to plan only. Higher presets only plan. NO_COLOR disables ANSI styling. Use --help for syntax, --json for one structured result and --version for the CLI version. Audit checks configuration and paths. Dry runs report required controls without signing or claiming coverage. Validated plans may include requirements that block publication.

Configuration is UTF-8 JSON, limited to 1 MiB, depth 16 and 32,768 parser events. Unknown fields and duplicate keys fail. Use [schema v1](docs/project.schema.json) and [an example](examples/project.json). The C++ validator also enforces lexical unsigned numbers, filesystem checks, preset requirements and policy combinations. No legacy schema is accepted. Paths must be project-relative without parent traversal. The destination must be absent with an existing parent. A preset override may increase the baseline. The optional budget defaults to 10,000 instructions. Do not put secrets in JSON. Asset names use UTF-8 relative IDs and lowercase txt, str, bin, dat, json, jpg or png extensions. Review their contents before packing.

|Exit|Meaning|
|---|---|
|0|Requested operation succeeded within its documented scope|
|2–5|Usage, configuration, I/O or policy failure respectively|
|6–9|Authentication, malformed input, budget or internal failure respectively|

## Integrate source and SDK

```powershell
python functions/inventory.py --config examples/project.json --cli $c
python functions/inventory.py --config examples/project.json --cli $c --keys out/dev-keys --emit out/integrated
python benchmarks/run.py out/vs2022/Release
python tools/bundle.py out/centerra-dev.zip
```

Build the generated translation units in place of their originals and link Centerra::SDK. The sample's CMake equivalence target does this automatically. The template in [tests/CMakeLists.txt](tests/CMakeLists.txt) uses temporary development keys. Never deploy test keys. See [integration](docs/integration.md), [formats](docs/formats.md), [operations](docs/operations.md), [coverage](docs/coverage.json) and [measurements](docs/benchmarks.json).

The bundle is an unsigned developer SDK. Its inventory helps reproduce local checks. Obtain trust pins independently. The repository contains the compiler frontend, source examples and test tools separately from the SDK archive.
