# Centerra Protect X

The build host owns project selection, source and asset roots, configuration, trust pins and the destination parent. Never point a privileged build at an untrusted checkout. The CLI translates requests into typed policy. The pipeline must verify all mandatory capabilities before publishing. A valid plan does not imply a protected product. Development artifacts cannot satisfy production policy.

The SDK consumes bounded snapshots. Binary readers share explicit little-endian fields and checked slices. Signature verification uses caller-selected keys, independent of the package. Authenticated content still passes semantic checks. Secrets cross the provider boundary only where needed. Release signing, licensing and update authorities must be distinct. Production requires independent approval and a managed trust store.

The compiler boundary is explicit developer integration. Inventory and policy precede generation. Only a proven subset may be compiled. A verifier separates wire bytes from executable instructions. Native code stays subject to compiler mitigations. No arbitrary binary rewriting, OS introspection or process interference.

Development proceeds through the gates in [the specification](requirements.txt). See [status](../PROJECT_STATUS.md) for actual coverage. The trust model applies even to planned features.
