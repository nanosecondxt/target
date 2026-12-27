#pragma once
#include <centerra/crypto.hpp>
#include <iostream>
using namespace centerra;
inline void check(bool v) {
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
#define TEST_END                                                                                        \
    return 0;                                                                                           \
    }                                                                                                   \
    catch (const std::exception &e) {                                                                   \
        std::cerr << e.what();                                                                          \
        return 1;                                                                                       \
    }
