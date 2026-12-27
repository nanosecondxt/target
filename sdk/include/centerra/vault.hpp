#pragma once
#include "providers.hpp"
#include <mutex>
namespace centerra {
Bytes pack(const std::filesystem::path &, const Signer &, bool compress = true);
class Vault {
    struct Entry {
        size_t header, offset, size;
        uint32_t original, method, index;
    };
    Bytes storage;
    std::map<std::string, Entry> index;
    std::unique_ptr<Secret> key;
    mutable std::mutex mutex;
    mutable std::map<std::string, std::shared_ptr<const Secret>> cache;
    mutable size_t cached = 0;

  public:
    Vault(Bytes data, const Trust &);
    std::shared_ptr<const Secret> get(const std::string &) const;
    void verify_all() const;
    size_t count() const { return index.size(); }
};
} // namespace centerra
