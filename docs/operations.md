# Operations

## Development

Start with the keygen example in README. It creates separate P-256 key pairs for release, vault, code, license and update. Each .dpapi file wraps a u32 purpose and a 104-byte CNG private key blob for the current Windows user. Keep these files in a private ACL-protected build directory. Verification accepts a separate directory containing only enrolled .pub files. Vault decryption also requires the original Windows user's DPAPI access. A client distribution system for wrapped resource keys remains to be built.

Use a fresh directory for rotation. Enroll new pins through a trusted channel before switching signers. SDK Trust supports overlapping pins per purpose, with revoked IDs taking precedence. CLI commands select one local pin per role. Remove retired pins after migration. On compromise stop signing, revoke IDs, rotate through an independent administrator, reissue licenses, rebuild assets with fresh keys and reverify installations. Restoring an old trust directory can undo local revocation. Keep authoritative state off the client.

```powershell
$c = "./out/vs2022/Release/centerra.exe"
$expiry = [DateTimeOffset]::UtcNow.AddDays(7).ToUnixTimeSeconds()
& $c license issue --product Example --id trial-1 --feature export --expires $expiry --keys out/dev-keys --output out/trial.cplic
& $c license verify --product Example --feature export --keys out/dev-keys --input out/trial.cplic
& $c update pack --product Example --version 2 --floor 1 --keys out/dev-keys --input examples/assets/greeting.txt --output out/greeting.cpupdate
& $c update verify --product Example --floor 1 --keys out/dev-keys --input out/greeting.cpupdate
New-Item -ItemType Directory -Path out/local-install
& $c update install --product Example --floor 1 --keys out/dev-keys --input out/greeting.cpupdate --root out/local-install
```

Renew by issuing a fresh ID and revoking the superseded grant in the application's trusted list. The CLI handles one feature. The SDK handles sets. Use a trusted clock and external authorization service for critical decisions. There is no grace-period bypass.

## Updates and recovery

The update contains data only. Use an existing dedicated local root per product. Writers hold an exclusive file lock. The installer verifies purpose, product, hash, minimum compatibility and increasing version, stages a fixed filename, rereads and checks staged bytes, then renames the new directory to release-N. Successful return signals commit. No package supplies a filesystem path or executes code. Use the installed version or an independently maintained trusted minimum as the floor. Update packing uses --floor as the minimum compatible installed version.

Recovery selects the highest numbered committed directory, verifies it against the trusted floor and returns authenticated bytes. Uncommitted staging directories are ignored. If verification fails, stop and restore from a separately verified backup or re-provision a fresh installation root with a newly approved floor. Do not reduce the floor to bypass a failed check. After a crash inspect abandoned staging directories under exclusive admin control. Atomic publication assumes same-volume local rename, stable parent ACLs and a functioning filesystem. There is no guarantee against disk rollback or physical power loss.

## Production approval checklist

These are deployment requirements. The development CLI refuses production mode.

- Check ownership, dependency advisories, license terms, release policy, compiler flags and a clean reproducible build. Audit the source mapping, run equivalence tests and enforce performance budgets.
- Require independent build and security approvals, hardware-backed purpose-specific non-exportable keys, short-lived credentials, separately managed revocation and an audited signer. The Signer interface can receive external signatures. An already provisioned Windows KSP or platform key can be opened with stored_signer. No HSM endpoint is connected.
- Sign eligible Windows binaries with an approved code-signing certificate and timestamp service before hashing them. Verify the certificate identity, chain and revocation independently on a clean verifier. No release certificate is bundled or inferred.
- Generate signed provenance and SBOM, verify final hashes and entitlements with independently distributed pins, and keep PDBs, keys, coverage mappings and private sources off distribution media.
- Test interruption, key loss, rollback, offline behavior and restore drills. Obtain independent security approval prior to release.

## Troubleshooting

|Symptom|Action|
|---|---|
|MSBuild worker stalls|Use /m:1 /nr:false as shown in README. The project uses embedded compiler debug records to avoid a shared compiler PDB.|
|Missing clang.cindex|Install the pinned wheel with the same Python interpreter CMake selected. Check out/tools.|
|Invalid configuration|Compare against the schema and examples. Remove unsupported settings. Choose a new output path.|
|Provider or signature failure|Check the enrolled purpose and user profile. Re-enroll through a trusted channel. Never import a pin from the suspect package.|
|Unsupported transformation|Inspect the report. Keep explicitly permitted native code or isolate pure expressions and retest. Required policies must fail until supported.|
|Windows mitigation check fails|Inspect dumpbin /headers /loadconfig manually on localized toolchains and verify compiler and linker flags before deployment.|
