#include <stdint.h>

struct mixed {
    uint32_t tag;
    double amount;
    uint64_t wide;
};

struct pair {
    double first;
    double second;
};

struct mixed fold(uint32_t, ...);
struct pair shift(double, struct pair, float);
