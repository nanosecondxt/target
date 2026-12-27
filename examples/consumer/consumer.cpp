#include <centerra/manifest.hpp>
#include <centerra/vault.hpp>
#include <iostream>

int wmain(int argc, wchar_t** argv) try {
    using namespace centerra;
    if (argc != 3) return 2;
    std::filesystem::path root(argv[1]), pins(argv[2]);
    Trust releases, assets;
    releases.enroll(read_file(pins / "release.pub", 72));
    assets.enroll(read_file(pins / "vault.pub", 72));
    auto release = open_release(read_file(root / "release.cpm"), releases, root, "Example", 1);
    Vault vault(std::move(release.components.at("assets.cpvault")), assets);
    auto value = vault.get("greeting.txt");
    auto text = value->view();
    std::cout << "Verified greeting length " << text.size() << '\n';
    return text.empty() ? 1 : 0;
} catch (...) {
    return 6;
}
