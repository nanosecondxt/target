#include "check.hpp"
#include <random>
unsigned mix(unsigned);
unsigned increment(unsigned);
unsigned flip(unsigned);
int mix(int);
int main() try {
    std::mt19937 g(78);
    for (unsigned i = 0; i < 10003; ++i) {
        unsigned x = i == 0 ? 0 : i == 1 ? UINT_MAX : i == 2 ? 1 : g();
        check(mix(x) == ((x * 33u) ^ 17u));
        check(increment(x) == x + 1u);
        check(flip(x) == ~x);
    }
    check(mix(-7) == -7);
    TEST_END
