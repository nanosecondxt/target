# Standalone Windows applications

Only use clean build outputs under your control. Centerra checks PE headers and reads bounded snapshots. It never runs the application. All file paths should be on local drives in stable directories with restricted write access. Output destinations must be new. Keep keys and tools in separately controlled directories.

## One signed EXE

Use menu choice 1. To find an existing certificate thumbprint, use PowerShell under your own account.

```powershell
Get-ChildItem Cert:\CurrentUser\My -CodeSigningCert | Where-Object HasPrivateKey | Select-Object Subject, Thumbprint, NotAfter
```

If the list is empty, use detached signatures for local checks. For Windows publisher identity you need an appropriate code-signing certificate. Choose the correct identity yourself. Supply the 40 hexadecimal thumbprint characters. Never paste a private key, password or token.

```powershell
$c = "./out/vs2022/Release/centerra.exe"
$cert = Read-Host "Thumbprint"
& $c exe sign --input ".\MyApp.exe" --cert $cert
& $c exe verify --input ".\MyApp.signed.exe" --cert $cert
```

The signing path invokes [Microsoft SignTool](https://learn.microsoft.com/en-us/windows/win32/seccrypto/signtool) from the matching Windows SDK x64 bin directory. It selects the current user's My store certificate by thumbprint, uses SHA-256 for the file digest, and requires a successful trust check against that certificate. This version does not add a trusted timestamp. It refuses existing certificate tables. Use an unsigned original build. The optional --output chooses a new filename. The signed copy must fit the 64 MiB reader limit. Failure to access the key or validate the chain, including missing cached revocation information, can block publication. The default Windows verification mode checks trust without pinning a specific publisher. Use --cert for an expected signer. Windows signature verification does not establish that a program is benign.

## Detached integrity checks

```powershell
$c = "./out/vs2022/Release/centerra.exe"
& $c exe seal --input ".\MyApp.exe"
& $c exe check --input ".\MyApp.exe"
```

Seal produces MyApp.exe.cpxsig. On first use it creates a dedicated key directory under %LOCALAPPDATA%\Centerra-EXE-Keys-v1. Use --keys DIR to choose an alternative dedicated directory. If it already exists, it must contain the expected keys. The private exe.dpapi is protected for the Windows user. Keep it off distribution media. For another verifier, provision exe.pub through a trusted channel into a separate directory and pass that directory to --keys. Never accept the public key supplied by an untrusted distributor. Replacing the authorized key or controlling the user account undermines this check.

Seal only after all other edits and signing. A change to the filename, file content, signature, or pinned identity causes verification failure. The receipt contains no version floor or expiration. A previously valid pair can be replayed. Retain trusted version policy separately. To create a subsequent receipt without overwriting a prior release, select a fresh build directory. If keys are lost or compromised, stop trusting the old pin, create a new dedicated key directory and sign fresh verified builds. Re-enroll the new public key independently.
