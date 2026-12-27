unsigned mix(unsigned x) { return (x * 33u) ^ 17u; }
unsigned increment(unsigned x) { return x + 1u; }
int mix(int x) { return x; }
static unsigned recurse(unsigned n) { return n ? recurse(n-1) : 0; }
struct Point { Point() {} ~Point() {} unsigned get() const { return 1; } };
template<class T> T twice(T x) { return x + x; }
int other() { auto f = []{return 5;}; return f(); }
