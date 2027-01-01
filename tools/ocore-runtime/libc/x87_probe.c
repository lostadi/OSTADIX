#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#if !defined(__linux__) || !defined(__x86_64__) || __LDBL_MANT_DIG__ != 64
#error Linux x86-64 SysV x87 required
#endif
typedef unsigned char B;
struct item {
    uint16_t exp;
    uint64_t sig;
};
#define J UINT64_C(0x8000000000000000)
/* Both signs for each canonical encoding. Exponents are biased. No
   floating operations construct, pass or inspect NaNs in the C probe. */
static const struct item values[] = {
    {0, 0},
    {0, 1},
    {0, J - 1},
    {1, J},
    {0x3197, J + 0x12345},
    {0x3fff, J},
    {0x3fff, J + 1},
    {0x4002, 0xda77449ac6a630a5ULL},
    {0x7ffe, ~0ULL},
    {0x7fff, J},
    {0x7fff, J + 1},
    {0x7fff, 0xbbbb11117777aaaaULL},
    {0x7fff, 0xc000000000000000ULL},
    {0x7fff, 0xfdcd3456789abcdeULL},
};
static const unsigned count = 2 * sizeof values / sizeof values[0];
static void put(B *p, unsigned i, B pad) {
    const struct item *v = &values[i / 2];
    uint16_t se = v->exp | ((i & 1) << 15);
    memset(p, pad, 16);
    memcpy(p, &v->sig, 8);
    memcpy(p + 8, &se, 2);
}
extern void observe_real(const B *, B *, const B *);
extern void observe_imag(const B *, B *, const B *);
static uint16_t word(const B *p) {
    uint16_t x;
    memcpy(&x, p, 2);
    return x;
}
static uint32_t dword(const B *p) {
    uint32_t x;
    memcpy(&x, p, 4);
    return x;
}
static void save(const B *p, size_t n) {
    if (fwrite(p, 1, n, stdout) != n)
        exit(90);
}
int main(int argc, char **argv) {
    if ((argc != 2 && argc != 3) || (strcmp(argv[1], "masked") && strcmp(argv[1], "clear")) ||
        (argc == 3 && strcmp(argv[2], "swap")))
        return 2;
    const int swap = argc == 3;
    _Alignas(16) B pair[32], seed[512] = {0}, obs[2112];
    B *before = obs, *after = obs + 512, *ret = obs + 1024, *post = obs + 1056, *copy = obs + 1568;
    unsigned n = 0, errors = 0, signaling = 0;
    const unsigned pc[] = {0, 2, 3};
    const unsigned flags[] = {0, 1, 2, 4, 8, 16, 32, 63};
    /* Use clean exception flags whenever exceptions are unmasked.
       Masked runs seed x87 and SSE indicators independently. */
    const int unmask = !strcmp(argv[1], "clear");
    for (unsigned ri = 0; ri < 4; ri++)
        for (unsigned pi = 0; pi < 3; pi++)
            for (unsigned si = 0; si < (unmask ? 1u : 8u); si++) {
                uint16_t cw = 0x40 | (unmask ? 0 : 63) | (pc[pi] << 8) | (ri << 10), sw = flags[si];
                uint32_t mx =
                    (unmask ? 0 : 0x1f80) | (ri << 13) | (unmask ? 0 : flags[(si * 3) % 8]);
                memcpy(seed, &cw, 2);
                memcpy(seed + 2, &sw, 2);
                memcpy(seed + 24, &mx, 4);
                for (unsigned re = 0; re < count; re++)
                    for (unsigned im = 0; im < count; im++) {
                        put(pair, re, 0x53 ^ im);
                        put(pair + 16, im, 0xb6 ^ re);
                        for (unsigned k = 0; k < 2; k++) {
                            memset(obs, 0xa4, sizeof obs);
                            ((k || swap) ? observe_imag : observe_real)(pair, obs, seed);
                            const B *expected = pair + 16 * k;
                            n++;
                            if (((k ? im : re) / 2) == 10 || ((k ? im : re) / 2) == 11)
                                signaling++;
                            unsigned valid =
                                !memcmp(expected, after + 32, 10) && !memcmp(expected, ret, 10) &&
                                !memcmp(pair, copy, 32) && word(before) == cw &&
                                word(before + 2) == sw && before[4] == 0 &&
                                dword(before + 24) == mx && word(after) == cw &&
                                word(after + 2) == (sw | 0x3800) && after[4] == 0x80 &&
                                dword(after + 24) == mx && word(post) == cw &&
                                word(post + 2) == sw && post[4] == 0 && dword(post + 24) == mx;
                            if (!valid)
                                errors++;
                            /* Each record contains two 10-byte representations, then three
                               snapshots of FCW, FSW, FTW and MXCSR (9 bytes each). */
                            save(after + 32, 10);
                            save(ret, 10);
                            save(before, 5);
                            save(before + 24, 4);
                            save(after, 5);
                            save(after + 24, 4);
                            save(post, 5);
                            save(post + 24, 4);
                        }
                    }
            }
    if (fflush(stdout))
        return 91;
    fprintf(stderr, "observed=%u errors=%u signaling=%u unmasked=%d\n", n, errors, signaling,
            unmask);
    return errors ? 8 : 0;
}
