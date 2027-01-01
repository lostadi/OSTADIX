/* Hosted Linux diagnostic against the original static musl archive. */
#include "ilp32_abi.h"
#include <limits.h>
#include <math.h>
#include <setjmp.h>
#include <string.h>
#include <unistd.h>

_Static_assert(sizeof(void *) == 4 && sizeof(long) == 4 && sizeof(int) == 4,
               "requires ILP32");
_Static_assert(sizeof(double) == 8 && sizeof(float) == 4, "requires binary64 and binary32");
#if defined(__i686__) && defined(__i386__)
_Static_assert(sizeof(jmp_buf) == 156, "wrong i386 save area");
#elif defined(__ARM_ARCH_7A__) && defined(__ARM_PCS_VFP) && !defined(__thumb__)
_Static_assert(sizeof(jmp_buf) == 392, "wrong Arm save area");
#else
#error unexpected target or ABI
#endif

static int nested(jmp_buf outer, volatile uint32_t *state)
{
    jmp_buf inner;
    switch (setjmp(inner)) {
    case 0:
        *state += 97u;
        longjmp(inner, 0);
    case 1:
        *state ^= 0xaaaaaaaa;
        longjmp(inner, -9);
    case -9:
        *state += 5u;
        longjmp(outer, INT_MIN);
    default:
        return 70;
    }
}

static int transfer(uint32_t seed, uint32_t *result)
{
    jmp_buf outer;
    volatile uint32_t state = seed;
    switch (setjmp(outer)) {
    case 0:
        return nested(outer, &state);
    case INT_MIN:
        *result = state;
        return 0;
    default:
        return 71;
    }
}

int main(void)
{
    uint32_t seed;
    ssize_t count;
    while ((count = read(0, &seed, sizeof seed)) == sizeof seed) {
        struct mixed arg = {0x89abcdefu, -2.5 - (seed & 31) * 0.125, ((uint64_t)seed << 32) | 0x12345678u};
        struct mixed value = fold(seed, (signed char)-7, 1.75f, arg, UINT64_C(0xfedcba9876543210));
        struct pair out = shift(0.125, (struct pair){value.amount, 2.25}, -0.75f);
        double integral;
        double fraction = modf(out.first, &integral);
        double zero = copysign(0.0, fraction);
        uint64_t payload = UINT64_C(0x7ff8000000000000) | seed;
        double nan_bits;
        memcpy(&nan_bits, &payload, 8);
        nan_bits = copysign(nan_bits, fraction);
        uint32_t data[16] = {value.tag};
        memcpy(data + 1, &value.wide, 8);
        memcpy(data + 3, &out.first, 8);
        memcpy(data + 5, &out.second, 8);
        memcpy(data + 7, &integral, 8);
        memcpy(data + 9, &fraction, 8);
        memcpy(data + 11, &zero, 8);
        memcpy(data + 13, &nan_bits, 8);
        int status = transfer(seed, data + 15);
        if (status) return status;
        if (write(1, data, sizeof data) != sizeof data) return 72;
    }
    return count == 0 ? 0 : 73;
}
