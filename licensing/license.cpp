#include <centerra/license.hpp>
#include <centerra/configuration.hpp>
namespace centerra {
namespace {
void validate(const License &l) {
    identifier(l.product);
    identifier(l.id);
    require(l.issued && l.expires > l.issued && l.offline <= l.expires - l.issued &&
                !l.features.empty() && l.features.size() <= 128,
            Code::config, "Invalid validity period or entitlements");
    for (auto &f : l.features)
        identifier(f);
}
} // namespace
Bytes issue(const License &l, const Signer &s) {
    validate(l);
    Writer w;
    w.text(l.product);
    w.text(l.id);
    w.u32(l.issued);
    w.u32(l.expires);
    w.u32(l.offline);
    w.u32(static_cast<uint32_t>(l.features.size()));
    for (auto &f : l.features)
        w.text(f);
    return signed_package(Role::license, w.data, s);
}
License authorize(View data, const Trust &trust, std::string_view product, uint32_t now,
                  const std::set<std::string> &revoked) {
    Reader r(authenticate(Role::license, data, trust));
    License l{r.text(96), r.text(96), r.u32(), r.u32(), r.u32(), {}};
    auto n = r.u32();
    require(n <= 128, Code::malformed, "Excessive entitlements");
    while (n--)
        require(l.features.insert(r.text(96)).second, Code::malformed, "Duplicate entitlement");
    r.end();
    validate(l);
    require(l.product == product && !revoked.contains(l.id) && now >= l.issued && now < l.expires &&
                (!l.offline || now - l.issued < l.offline),
            Code::policy, "License invalid, revoked or outside validity window");
    return l;
}
} // namespace centerra
