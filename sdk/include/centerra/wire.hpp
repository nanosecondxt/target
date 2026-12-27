#pragma once
#include "crypto.hpp"
#include <filesystem>
namespace centerra {
constexpr size_t limit = 64ull << 20;
struct Writer {
    Bytes data;
    void add(View);
    void u32(uint32_t);
    void blob(View);
    void text(std::string_view s) { blob(bytes(s)); }
};
class Reader {
    View v;

  public:
    explicit Reader(View b) : v(b) {}
    View take(size_t);
    uint32_t u32();
    View blob(size_t max);
    std::string text(size_t max);
    void end() const;
    size_t remaining() const { return v.size(); }
};
Bytes read_file(const std::filesystem::path &, size_t max = limit);
void publish(const std::filesystem::path &, View);
class Stage {
    std::filesystem::path target;
    bool committed = false;

  public:
    const std::filesystem::path path;
    explicit Stage(const std::filesystem::path &);
    Stage(const Stage &) = delete;
    void commit();
    ~Stage();
};
} // namespace centerra
