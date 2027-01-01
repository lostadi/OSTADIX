/* Separate translation unit so the C calling conventions are exercised. */
#include "ilp32_abi.h"
#include <stdarg.h>

struct mixed fold(uint32_t seed, ...)
{
    va_list ap;
    va_start(ap, seed);
    int small = va_arg(ap, int);
    double scale = va_arg(ap, double);
    struct mixed input = va_arg(ap, struct mixed);
    uint64_t mask = va_arg(ap, uint64_t);
    va_end(ap);
    input.tag += seed + (uint32_t)small;
    input.amount *= scale;
    input.wide ^= mask;
    return input;
}

struct pair shift(double dx, struct pair input, float dy)
{
    input.first += dx;
    input.second += dy;
    return input;
}
