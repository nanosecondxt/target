#include <centerra/vault.hpp>
#include <centerra/configuration.hpp>
#include <windows.h>
#include <compressapi.h>
#include <algorithm>
namespace centerra {
namespace {
constexpr uint32_t max_entry = 8 << 20, max_entries = 2048;
Bytes nonce(uint32_t id) {
    Writer w;
    w.u32(0);
    w.u32(0);
    w.u32(id);
    return w.data;
}
void valid(const std::string &id) {
    require(!id.empty() && id.size() <= 512 && id.front() != '/' && id.back() != '/' &&
                id.find("//") == id.npos && id.find_first_of("\\:") == id.npos &&
                MultiByteToWideChar(CP_UTF8, MB_ERR_INVALID_CHARS, id.data(),
                                    static_cast<int>(id.size()), nullptr, 0) > 0,
            Code::malformed, "Invalid resource name");
    auto path = path_of(id);
    for (auto &part : path)
        require(part != "." && part != "..", Code::malformed, "Invalid resource component");
    auto ext = path.extension();
    require(ext == ".txt" || ext == ".png" || ext == ".jpg" || ext == ".bin" || ext == ".dat" ||
                ext == ".json" || ext == ".str",
            Code::policy, "Asset extension outside allowlist");
}
struct Compressor {
    COMPRESSOR_HANDLE h{};
    ~Compressor() {
        if (h)
            CloseCompressor(h);
    }
};
struct Decompressor {
    DECOMPRESSOR_HANDLE h{};
    ~Decompressor() {
        if (h)
            CloseDecompressor(h);
    }
};
Secret expand(View b, size_t n) {
    Decompressor d;
    SIZE_T used = 0;
    Bytes out(n);
    require(CreateDecompressor(COMPRESS_ALGORITHM_XPRESS, nullptr, &d.h) != 0, Code::internal,
            "XPRESS unavailable");
    if (!Decompress(d.h, const_cast<Byte *>(b.data()), b.size(), out.data(), n, &used) || used != n) {
        SecureZeroMemory(out.data(), n);
        throw Error(Code::malformed, "Resource decompression failed");
    }
    return Secret(std::move(out));
}
} // namespace
Bytes pack(const fs::path &source, const Signer &signer, bool compress) {
    auto root = fs::absolute(source).lexically_normal();
    safe_path(root);
    std::map<std::string, fs::path> files;
    size_t nodes = 0;
    for (auto &f : fs::recursive_directory_iterator(root)) {
        require(++nodes <= 4096, Code::budget, "Too many filesystem entries");
        safe_path(f.path());
        if (f.is_directory())
            continue;
        auto rel = f.path().lexically_relative(root).generic_u8string();
        std::string id(rel.begin(), rel.end());
        valid(id);
        require(f.is_regular_file() && fs::hard_link_count(f.path()) == 1 &&
                    files.size() < max_entries && files.emplace(id, f.path()).second,
                Code::policy, "Invalid resource set");
    }
    require(!files.empty(), Code::policy, "Empty vault refused");
    Secret key(random_bytes(32));
    Writer w;
    w.u32(1);
    w.blob(protect_local(key.view()));
    w.u32(static_cast<uint32_t>(files.size()));
    uint32_t i = 0;
    size_t total = 0;
    for (auto &[id, path] : files) {
        Secret input(read_file(path, max_entry));
        View data = input.view();
        total += data.size();
        require(total <= limit, Code::budget, "Resource total too large");
        Bytes compressed;
        uint32_t method = 0;
        if (compress && data.size() >= 256) {
            Compressor c;
            SIZE_T used = 0;
            require(CreateCompressor(COMPRESS_ALGORITHM_XPRESS, nullptr, &c.h) != 0, Code::internal,
                    "XPRESS unavailable");
            compressed.resize(data.size());
            if (Compress(c.h, const_cast<Byte *>(data.data()), data.size(), compressed.data(),
                         compressed.size(), &used)) {
                if (used < data.size()) {
                    method = 1;
                    data = View(compressed).first(used);
                }
            } else
                require(GetLastError() == ERROR_INSUFFICIENT_BUFFER, Code::internal,
                        "Compression failure");
        }
        Secret scratch(std::move(compressed));
        auto begin = w.data.size();
        w.text(id);
        w.u32(method);
        w.u32(static_cast<uint32_t>(input.view().size()));
        w.u32(static_cast<uint32_t>(data.size()));
        auto box = detail::encrypt(key.view(), nonce(++i), View(w.data).subspan(begin), data);
        w.add(box.ciphertext);
        w.add(box.tag);
    }
    return signed_package(Role::vault, w.data, signer);
}
Vault::Vault(Bytes data, const Trust &trust) : storage(std::move(data)) {
    auto payload = authenticate(Role::vault, storage, trust);
    Reader reader(payload);
    require(reader.u32() == 1, Code::malformed, "Unknown vault cipher");
    auto wrapped = reader.blob(16384);
    auto count = reader.u32();
    require(count > 0 && count <= max_entries, Code::malformed, "Invalid entry count");
    size_t total = 0;
    for (uint32_t i = 1; i <= count; ++i) {
        auto start = storage.size() - 64 - reader.remaining();
        auto id = reader.text(512);
        valid(id);
        auto method = reader.u32(), original = reader.u32(), size = reader.u32();
        require(
            original <= max_entry &&
                ((method == 0 && size == original) || (method == 1 && size > 0 && size < original)) &&
                (total += original) <= limit,
            Code::malformed, "Invalid compression or length");
        auto offset = storage.size() - 64 - reader.remaining();
        reader.take(size);
        reader.take(16);
        require(index.emplace(id, Entry{start, offset, size, original, method, i}).second,
                Code::malformed, "Duplicate identifier");
    }
    reader.end();
    key = std::make_unique<Secret>(unprotect_local(wrapped));
    require(key->view().size() == 32, Code::authentication, "Invalid vault key");
}
std::shared_ptr<const Secret> Vault::get(const std::string &id) const {
    std::lock_guard lock(mutex);
    if (cache.contains(id))
        return cache.at(id);
    require(index.contains(id), Code::io, "Unknown resource");
    auto &e = index.at(id);
    View v = storage;
    auto plain = decrypt(key->view(), nonce(e.index), v.subspan(e.header, e.offset - e.header),
                         v.subspan(e.offset, e.size), v.subspan(e.offset + e.size, 16));
    auto value =
        std::make_shared<Secret>(e.method ? expand(plain.view(), e.original) : std::move(plain));
    if (e.original <= max_entry - cached) {
        cache.emplace(id, value);
        cached += e.original;
    }
    return value;
}
void Vault::verify_all() const {
    for (auto &[id, e] : index)
        get(id);
}
} // namespace centerra
