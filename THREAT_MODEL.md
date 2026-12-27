# Boundaries and recovery

Assume a distributor can substitute any file. A signed input can still be malformed. The enrolled public keys, policy, approved build host, SDK binary and local directory ACLs are trusted. Development keys are local to a user. Any process acting as that user may be able to use them. Distribution must never enroll trust from an artifact's own contents.

|Capability and asset|Boundary and intended controls|Verification and residual risk|Recovery|
|---|---|---|---|
|Modify resources or bytecode|Package to SDK, external signature pin, authenticated encryption and VM validation|Mutate headers, bodies, tags and code. An authorized process can inspect plaintext.|Reject and fetch known-good release|
|Read copied encrypted assets|Storage to authorized user, per-package keys and restricted key access|Wrong-key tests. Names, lengths and timing can leak.|Replace exposed assets and rotate keys|
|Forge licenses or replay grants|Issuer to client, purpose-bound signatures, product, entitlement and validity checks|Negative and expiry tests. Offline clocks and revocation data can be stale.|Revoke, renew and require online authorization for sensitive operations|
|Replace or roll back updates|Distributor to installer, signed payload, trusted version floor, staged commit|Simulate tampering and interruption. Local administrators can restore old state.|Retain last verified installation and restore trusted floor|
|Supply malicious inputs|File to parser, bounded reads, checked arithmetic, strict versions, instruction budgets|Fuzz, truncate and exhaust budgets. Resource exhaustion remains possible.|Reject without publishing and patch parser|
|Compromise signing worker or dependencies|Source to artifact, dependency hashes, isolated authorities and approval|Compare provenance and inspect mitigations. An authorized signer can sign bad data.|Freeze distribution, revoke trust, rebuild on clean host|
|Steal local secrets or control OS|Process boundary, DPAPI, hardware keys where available, short-lived authorization|Test provider failures. Memory, dumps, modified clients and hostile kernels defeat client checks.|Invalidate grants, rotate keys and move decisions server-side|

These are design controls. Check PROJECT_STATUS.md before relying on any feature. Failures must never trigger retaliation or affect unrelated files or processes.
