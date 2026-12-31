/* Independent native oracle for the fixed-vector transport fixture.
 * Pass scalars and AS0 pointers across the C ABI. Vector transport stays
 * inside the imported functions; every output store has alignment one.
 */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

extern void v_p(void *, void *, void *);
extern void v_f32(void *, void *, void *, float, float);
extern void v_f64(void *, void *, void *, double, double);
extern void v_i1(void *, const void *, const void *);
extern void v_i8(void *, const void *, const void *);
extern void v_i16(void *, const void *, const void *);
extern void v_i32(void *, const void *, const void *);
extern void v_i64(void *, const void *, const void *);

/* Both signs of zero, subnormals, finite values, infinities and signed
 * quiet/signaling NaNs. Never convert the FP payloads numerically.
 */
static const uint32_t xs32[] = {
    0, 0x80000000, 1, 0x807fffff, 0x3f800000, 0xbf123456,
    0x7f800000, 0xff800000, 0x7fc12345, 0xffc54321, 0x7fa12345, 0xffa6789a
};
static const uint64_t xs64[] = {
    0, 0x8000000000000000ULL, 1, 0x800fffffffffffffULL,
    0x3ff0000000000000ULL, 0xbfe0123456789abcULL,
    0x7ff0000000000000ULL, 0xfff0000000000000ULL,
    0x7ff8123456789abcULL, 0xfff8abcdef123456ULL,
    0x7ff4000012345678ULL, 0xfff40000abcdef12ULL
};

enum { CASES = 12, SIZE = 40, FILL = 0x6e };
_Static_assert(sizeof xs32 == CASES * sizeof(float) && sizeof xs64 == CASES * sizeof(double)
               && sizeof(void *) == 8, "requires 32/64-bit float/double and 64-bit pointers");

static void check(const unsigned char *buf, const void *expected, size_t n, const char *tag) {
    unsigned char wanted[SIZE];
    memset(wanted, FILL, SIZE);
    memcpy(wanted + 1, expected, n);
    if (memcmp(buf, wanted, SIZE)) {
        fprintf(stderr, "mismatch %s\n", tag);
        exit(81);
    }
    if (fwrite(buf + 1, 1, n, stdout) != n) exit(90);
}

#define BUFFER(name) unsigned char name[SIZE]; memset(name, FILL, SIZE)
#define FP_CASE(T, F) do {                                                       \
    uint##T##_t a = xs##T[i], b = xs##T[j], expected[] = {b, a, a, b};           \
    F x, y;                                                                      \
    memcpy(&x, &a, sizeof x);                                                    \
    memcpy(&y, &b, sizeof y);                                                    \
    BUFFER(out); BUFFER(bits); BUFFER(bytes);                                    \
    v_f##T(out + 1, bits + 1, bytes + 1, x, y);                                  \
    check(out, expected, sizeof expected, "f" #T);                                \
    check(bits, expected, sizeof expected, "i" #T " bits");                      \
    check(bytes, &a, sizeof a, "f" #T " raw");                                   \
} while (0)

#define INT_CASE(T) do {                                                         \
    uint##T##_t a = (uint##T##_t)(xs64[i] + i * 16381u);                        \
    uint##T##_t b = (uint##T##_t)(xs64[j] + j * 37u), expected[] = {b,a,a,b};  \
    BUFFER(out);                                                                 \
    v_i##T(out + 1, &a, &b);                                                      \
    check(out, expected, sizeof expected, "i" #T);                                \
} while (0)

int main(void) {
    unsigned char memory[CASES];
    for (unsigned i = 0; i < CASES; ++i) {
        for (unsigned j = 0; j < CASES; ++j) {
            FP_CASE(32, float);
            FP_CASE(64, double);
            INT_CASE(8);
            INT_CASE(16);
            INT_CASE(32);
            INT_CASE(64);

            unsigned char x = i & 1u, y = j & 1u;
            unsigned char mask = (x ? 0xc6 : 0) | (y ? 0x39 : 0);
            BUFFER(octet);
            v_i1(octet + 1, &x, &y);
            check(octet, &mask, 1, "mask");

            /* Compare live pointers here and emit only the deterministic
             * success marker across processes with different layouts. */
            void *a = i ? memory + i : NULL, *b = j ? memory + j : NULL;
            void *expected[] = {b, a, a, b};
            BUFFER(ptr);
            v_p(ptr + 1, a, b);
            if (ptr[0] != FILL || ptr[sizeof expected + 1] != FILL ||
                memcmp(ptr + 1, expected, sizeof expected)) {
                fputs("bad pointer identity\n", stderr);
                return 82;
            }
            if (putchar(0x7d) == EOF) return 90;
        }
    }
    return fflush(stdout) == 0 ? 0 : 91;
}
