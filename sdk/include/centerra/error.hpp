#pragma once
#include <stdexcept>
#include <string>
#include <string_view>
namespace centerra {
enum class Code {
    usage = 2,
    config = 3,
    io = 4,
    policy = 5,
    authentication = 6,
    malformed = 7,
    budget = 8,
    internal = 9
};
struct Error final : std::runtime_error {
    Code code;
    Error(Code c, const std::string &why) : runtime_error(why), code(c) {}
};
inline void require(bool ok, Code code, std::string_view why) {
    if (!ok)
        throw Error(code, std::string(why));
}
} // namespace centerra
