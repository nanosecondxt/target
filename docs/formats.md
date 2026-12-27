# Version 1 formats

Every integer is unsigned little-endian u32 unless specified. A blob is a length and exactly that many bytes. Text is a blob containing UTF-8. Product, build, feature and license IDs use 1–96 ASCII letters, digits, underscore, period or hyphen, starting alphanumeric. Maximum envelope size is 64 MiB. No optional padding, reserved extensions, overlaps, trailing bytes or implicit struct serialization are permitted.

## Signed envelope

Offset 0 holds four ASCII bytes CPX1. Offset 4 holds purpose (release 1, license 2, update 3, code 4, vault 5). Offset 8 holds SHA-256 of the 72-byte CNG P-256 ECCPUBLICBLOB. Offset 40 begins a payload blob. The last 64 bytes are the P-256 ECDSA signature as 32-byte big-endian r followed by 32-byte big-endian s. Hash every preceding byte with SHA-256. Authenticate with a caller-pinned, non-revoked key before interpreting payload. Purposes and version are mandatory.

|Payload|Fields in wire order|
|---|---|
|release.cpm|project text, build text, release, minimum reader 1, policy 1, count 1–128, repeated lowercase component text and 32-byte SHA-256. Flat filenames only. Total content ≤64 MiB.|
|.cplic|product text, license ID text, issued, expires, offline seconds, count 1–128, unique feature texts. Unix seconds. Issue inclusive, expiry exclusive. Zero offline means valid to expiry, otherwise apply the earlier cutoff.|
|.cpupdate|product text, version, minimum installed version, 32-byte SHA-256 of payload, nonempty data blob. No supplied destination path.|
|.cpvault|cipher 1, current-user DPAPI key blob ≤16 KiB, count 1–2048, consecutive records described below|
|.cpvm|VM version 1, function count 1–16, then each function as instruction count 1–4096 followed by that many 8-byte instructions|

Standalone .cpxsig files use purpose 6, with a payload containing the exact UTF-8 base filename as a text blob followed by the 32-byte SHA-256 digest of the entire EXE. The envelope is limited to 4 KiB. Verification requires an independently enrolled exe.pub. Embedded signatures use Windows Authenticode separately.

A vault record contains ID text (≤512 bytes), compression (0 raw or 1 XPRESS), original size, stored size, ciphertext of stored size and 16-byte GCM tag. The extension determines type. The ID through stored size is AAD. A new random 256-bit AES key is generated per vault. The nonce is eight zero bytes then the one-based record index as u32. Record position never repeats under that package key. Never reuse a vault key to repack. The writer enforces 2,048 records, 8 MiB per resource and 64 MiB cumulative plaintext. XPRESS must reduce size. Check GCM before decompressing into the declared bounded buffer. Build the in-memory index by advancing checked slices. Cache at most 8 MiB of plaintext internally. Outstanding caller references consume additional memory. Metadata and lengths are visible.

## Register machine

Each instruction contains four single bytes op, d, a, b then immediate k as u32. Unused fields must be zero. Every function takes one u32 in r0 and returns one u32. Registers 0–13 hold u32, 14–15 hold predicates. Arithmetic wraps modulo 2^32. Division by zero fails. Branches use absolute instruction indices within a function.

|Opcode|Action|
|---|---|
|0|d gets k|
|1–7|d gets a plus, minus, times, unsigned quotient, AND, OR or XOR with b respectively|
|8|d gets bitwise complement of a|
|9–10|predicate d gets a equals b or a less than b|
|11–12|jump to k unconditionally or when predicate a is true|
|13|call later function k with a and put result in d|
|14–15|load local word k to d or store a in local word k|
|16|call registered host ID k with a and put result in d|
|17|return a|

The worklist verifier intersects initialization masks at control-flow joins, rejects unreachable instructions, fallthrough, cycles in the call graph, invalid registers and unknown hosts. Loops may exhaust the step budget. Limit steps to 1–1,000,000 across all frames, depth to 16 and zero-initialized local memory to 64 words per frame. The caller can lower these limits. Hosts are trusted native code outside VM instruction metering. The CLI signs only host-free modules.
