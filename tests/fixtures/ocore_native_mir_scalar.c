/* Integer-only C input for the NativeIR to MIR route census (family 10).
 *
 * Every helper has external linkage and noinline, so the frontend never
 * turns a helper into an internal fastcc function. There is no memory, no
 * global, no floating point and no library call. Switch cases are sparse and
 * every arm computes, so the frontend keeps branch chains instead of
 * lookup tables. Callers of these functions must avoid C undefined behaviour:
 * no division by zero, no INT_MIN / -1 and no signed overflow.
 */

#define HELPER __attribute__((noinline))

HELPER _Bool scalar_is_odd(unsigned int x) {
    return (x & 1u) != 0;
}

HELPER _Bool scalar_in_range(int x, int lo, int hi) {
    return x >= lo && x <= hi;
}

/* Clamps to [-100, 100], not to the type's range, so the frontend keeps the
 * compares instead of forming a saturating intrinsic. */
HELPER signed char scalar_clamp_add(signed char a, signed char b) {
    int sum = (int)a + (int)b;
    if (sum > 100)
        return 100;
    if (sum < -100)
        return -100;
    return (signed char)sum;
}

HELPER signed char scalar_half_signed(signed char x) {
    return (signed char)(x / 2);
}

HELPER int scalar_classify(int x) {
    switch (x) {
    case -7:
        return 3 * x + 1;
    case 0:
        return x + 17;
    case 3:
        return x * x;
    case 100:
        return x - 5;
    case 1000:
        return x / 3;
    case 65536:
        return x >> 4;
    default:
        return x ^ 0x5a5a;
    }
}

HELPER unsigned int scalar_collatz_steps(unsigned int n) {
    unsigned int steps = 0;
    while (n > 1u && steps < 1000u) {
        n = (n & 1u) ? 3u * n + 1u : n / 2u;
        ++steps;
    }
    return steps;
}

HELPER unsigned long long scalar_fib(unsigned int n) {
    unsigned long long a = 0, b = 1;
    for (unsigned int i = 0; i < n; ++i) {
        unsigned long long t = a + b;
        a = b;
        b = t;
    }
    return a;
}

HELPER unsigned int scalar_gcd(unsigned int a, unsigned int b) {
    while (b != 0u) {
        unsigned int t = a % b;
        a = b;
        b = t;
    }
    return a;
}

HELPER long long scalar_div_mod(long long a, long long b) {
    return (a / b) * 1000 + (a % b);
}

HELPER unsigned int scalar_bits(unsigned long long x) {
    unsigned int count = 0;
    while (x != 0u) {
        x &= x - 1u;
        ++count;
    }
    return count;
}

HELPER int scalar_leading(unsigned int x) {
    return x ? __builtin_clz(x) : 32;
}

HELPER int scalar_max3(int a, int b, int c) {
    int m = a > b ? a : b;
    return m > c ? m : c;
}

HELPER unsigned int scalar_umin(unsigned int a, unsigned int b) {
    return a < b ? a : b;
}

HELPER int scalar_state_machine(int input, int steps) {
    int state = 0;
    int out = 0;
    for (int i = 0; i < steps; ++i) {
        switch (state) {
        case 0:
            state = (input >> (i & 7)) & 1 ? 5 : 9;
            out += 3;
            break;
        case 5:
            state = 9;
            out ^= i;
            break;
        case 9:
            state = out & 1 ? 0 : 5;
            out += i * 7;
            break;
        default:
            state = 0;
            out -= 1;
            break;
        }
    }
    return out + state;
}

HELPER unsigned short scalar_mix16(unsigned short a, unsigned short b) {
    return (unsigned short)((a * 31u) ^ (b >> 3));
}

HELPER long long scalar_driver(long long a, long long b) {
    long long acc = 0;
    if (scalar_is_odd((unsigned int)a))
        acc += 1;
    if (scalar_in_range((int)(a & 0xffff), 10, 1000))
        acc += 2;
    acc += scalar_clamp_add((signed char)(a & 0x3f), (signed char)(b & 0x3f));
    acc += scalar_classify((int)(b & 0xff));
    acc += (long long)scalar_gcd((unsigned int)(a & 0xffff) + 1u,
                                 (unsigned int)(b & 0xffff) + 1u);
    acc += (long long)scalar_fib((unsigned int)(a & 31));
    return acc;
}
