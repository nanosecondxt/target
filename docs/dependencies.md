# Dependency ledger

|Component|Scope|Pin and review|
|---|---|---|
|[nlohmann/json](https://github.com/nlohmann/json/releases/tag/v3.12.0)|C++ JSON, vendored under MIT|3.12.0 single header. CMake checks SHA-256 aaf127c04cb31c406e5b04a63f1ae89369fccde6d8fa7cdda1ed4f32dfc5de63. Preserve bytes on checkout.|
|[libclang](https://pypi.org/project/libclang/18.1.1/)|Python inventory and compiler tests only|18.1.1 Windows x64 wheel. SHA-256 in functions/requirements.txt. No transitive packages installed.|
|Windows SDK and runtime|BCrypt, NCrypt, Crypt32, Cabinet, Wintrust, kernel and process APIs|Built with SDK 10.0.26100.0 and MSVC 19.44.35230.0. Use supported Windows and VC++ x64 runtime updates.|
|Build host|CMake, Python and Visual Studio|Test environment used CMake 4.4.4, Python 3.14 and VS 2022 v143.|

Pinning detects changed inputs after enrollment. The downloaded sources have not had an independent code, license or vulnerability audit. Recheck advisories, signatures and hashes against approved sources before release. The wheel lives in the ignored local build tree. The runtime archive omits it.
