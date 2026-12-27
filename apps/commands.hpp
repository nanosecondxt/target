#pragma once
#include <centerra/configuration.hpp>
#include <centerra/license.hpp>
#include <ctime>
#include <centerra/update.hpp>
#include <centerra/vm.hpp>
#include <centerra/manifest.hpp>
#include <centerra/vault.hpp>
using namespace centerra;
using Options = std::map<std::string, std::string>;
Json executable_command(const std::string &cmd, const Options &options);
std::string select_executable();
inline const std::map<std::string, Role> roles = {{"release", Role::release},
                                                  {"vault", Role::vault},
                                                  {"license", Role::license},
                                                  {"code", Role::code},
                                                  {"update", Role::update}};
inline std::unique_ptr<Signer> signing(const fs::path &dir, const std::string &name) {
    return local_signer(read_file(dir / (name + ".dpapi"), 16384), roles.at(name));
}
inline Trust trusted(const fs::path &dir, const std::string &role) {
    Trust t;
    t.enroll(read_file(dir / (role + ".pub"), 72));
    return t;
}
inline Json package(const Project &p, const fs::path &keys) {
    require(p.preset == "light" && !p.config.contains("functionProtection"), Code::policy,
            "Development asset packaging supports Light only without function policies");
    auto signer = signing(keys, "release");
    auto vault = signing(keys, "vault");
    Stage stage(p.output);
    auto data = pack(p.assets, *vault, false);
    publish(stage.path / "assets.cpvault", data);
    Release r{p.config.at("project"),
              p.config.at("build"),
              number(p.config.at("release")),
              {{"assets.cpvault", std::move(data)}}};
    publish(stage.path / "release.cpm", manifest(r, *signer));
    auto release = open_release(read_file(stage.path / "release.cpm"), trusted(keys, "release"),
                                stage.path, r.project, r.version);
    Vault v(std::move(release.components.at("assets.cpvault")), trusted(keys, "vault"));
    v.verify_all();
    stage.commit();
    return {{"message", "Development assets and signed manifest verified"},
            {"published", true},
            {"resources", v.count()},
            {"applicationBuilt", false}};
}
