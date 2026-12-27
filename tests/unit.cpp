#include <centerra/configuration.hpp>
#include <iostream>
using namespace centerra;
void check(bool v) {
    if (!v)
        throw std::runtime_error("check failed");
}
template <class F> void rejects(F f) {
    try {
        f();
    } catch (const Error &) {
        return;
    }
    throw std::runtime_error("accepted invalid input");
}
int main() try {
    check(parse(R"({"hello":"世界"})").at("hello") == "世界");
    rejects([] { parse(R"({"a":1,"\u0061":2})"); });
    rejects([] { parse(std::string(32, '[') + std::string(32, ']')); });
    rejects([] { parse("null!"); });
    rejects([] { number(parse("4294967296")); });
    rejects([] { fields(parse(R"({"typo":true})"), {"safe"}); });
    rejects([] { safe_path(fs::absolute("NUL.txt"), true); });
    rejects([] { safe_path(fs::absolute("a:stream"), true); });
    return 0;
} catch (const std::exception &e) {
    std::cerr << e.what();
    return 1;
}
