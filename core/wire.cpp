#include <centerra/wire.hpp>
#include <centerra/configuration.hpp>
#include <windows.h>
namespace centerra {
void Writer::add(View b) {
    require(b.size() <= limit - data.size(), Code::budget, "Package exceeds 64 MiB");
    data.insert(data.end(), b.begin(), b.end());
}
void Writer::u32(uint32_t x) {
    Byte a[4];
    for (unsigned i = 0; i < 4; i++)
        a[i] = static_cast<Byte>(x >> (8 * i));
    add(a);
}
void Writer::blob(View b) {
    require(b.size() <= limit, Code::budget, "Oversized field");
    u32(static_cast<uint32_t>(b.size()));
    add(b);
}
View Reader::take(size_t n) {
    require(n <= v.size(), Code::malformed, "Truncated field");
    auto b = v.first(n);
    v = v.subspan(n);
    return b;
}
uint32_t Reader::u32() {
    auto b = take(4);
    uint32_t v32 = 0;
    for (unsigned i = 0; i < 4; ++i)
        v32 |= uint32_t(b[i]) << (8 * i);
    return v32;
}
View Reader::blob(size_t max) {
    auto n = u32();
    require(n <= max, Code::malformed, "Field exceeds limit");
    return take(n);
}
std::string Reader::text(size_t max) {
    auto b = blob(max);
    return {b.begin(), b.end()};
}
void Reader::end() const { require(v.empty(), Code::malformed, "Unexpected trailing bytes"); }
namespace {
struct File {
    HANDLE h;
    ~File() {
        if (h != INVALID_HANDLE_VALUE)
            CloseHandle(h);
    }
};
fs::path temp(const fs::path &dest) {
    safe_path(dest, true);
    return dest.parent_path() / (".centerra-" + hex(random_bytes(16)));
}
void move_new(const fs::path &src, const fs::path &dest) {
    require(MoveFileExW(src.c_str(), dest.c_str(), MOVEFILE_WRITE_THROUGH) != 0, Code::io,
            "Cannot publish to new destination");
}
} // namespace
Bytes read_file(const fs::path &p, size_t max) {
    auto path = fs::absolute(p).lexically_normal();
    safe_path(path);
    File f{CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ, nullptr, OPEN_EXISTING,
                       FILE_FLAG_OPEN_REPARSE_POINT, nullptr)};
    BY_HANDLE_FILE_INFORMATION info{};
    require(f.h != INVALID_HANDLE_VALUE && GetFileType(f.h) == FILE_TYPE_DISK &&
                GetFileInformationByHandle(f.h, &info) &&
                !(info.dwFileAttributes & (FILE_ATTRIBUTE_DIRECTORY | FILE_ATTRIBUTE_REPARSE_POINT)) &&
                !info.nFileSizeHigh && info.nFileSizeLow <= max && info.nFileSizeLow <= limit,
            Code::io, "Invalid file or size");
    Bytes v(info.nFileSizeLow);
    DWORD n = 0;
    require(v.empty() || (ReadFile(f.h, v.data(), info.nFileSizeLow, &n, nullptr) && n == v.size()),
            Code::io, "Short read");
    return v;
}
void publish(const fs::path &p, View data) {
    auto dest = fs::absolute(p).lexically_normal();
    auto t = temp(dest);
    require(data.size() <= limit, Code::budget, "File too large");
    bool created = false;
    try {
        {
            File f{CreateFileW(t.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_NEW, FILE_ATTRIBUTE_NORMAL,
                               nullptr)};
            created = f.h != INVALID_HANDLE_VALUE;
            DWORD n = 0;
            require(created &&
                        WriteFile(f.h, data.data(), static_cast<DWORD>(data.size()), &n, nullptr) &&
                        n == data.size() && FlushFileBuffers(f.h),
                    Code::io, "Failed to stage file");
        }
        move_new(t, dest);
    } catch (...) {
        if (created)
            DeleteFileW(t.c_str());
        throw;
    }
}
Stage::Stage(const fs::path &dest) : target(fs::absolute(dest).lexically_normal()), path(temp(target)) {
    require(CreateDirectoryW(path.c_str(), nullptr) != 0, Code::io, "Cannot create staging directory");
}
void Stage::commit() {
    require(!committed, Code::io, "Already committed");
    move_new(path, target);
    committed = true;
}
Stage::~Stage() {
    if (!committed) {
        std::error_code ec;
        fs::remove_all(path, ec);
    }
}
} // namespace centerra
