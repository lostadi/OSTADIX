/* LP64 Linux hosted observer for static musl. The observer includes only
   the generated and pinned corpus. Linker ownership is checked separately. */
typedef unsigned long U;
typedef unsigned char B;
_Static_assert(sizeof(U) == 8 && sizeof(long long) == 8 && sizeof(int) == 4, "requires LP64");
extern long write(int, const void *, U);
extern void free(void *);
extern void *__libc_realloc(void *, U);
extern void __qsort_r(void *, U, U, int (*)(const void *, const void *, void *), void *);
extern int ffs(int);
extern int ffsl(long);
extern int ffsll(long long);
extern U cttz32false(U), cttz32true(U), cttz64false(U), cttz64true(U);
#include "inputs.inc"
static int emit(const void *data, U count) {
    const B *p = data;
    while (count) {
        long n = write(1, p, count);
        if (n <= 0 || (U)n > count)
            return 1;
        count -= (U)n;
        p += n;
    }
    return 0;
}
static int cmp(const void *a, const void *b, void *arg) {
    U x = *(const U *)a, y = *(const U *)b;
    return *(int *)arg * ((x > y) - (x < y));
}
int main(void) {
    _Static_assert(sizeof words / sizeof words[0] > 81 * sizeof lengths / sizeof lengths[0] + 2049,
                   "corpus size");
    U batch[512][8];
    for (unsigned i = 0; i < sizeof words / sizeof words[0]; ++i) {
        U x = words[i], *row = batch[i % 512];
        row[0] = x;
        row[1] = ffs((int)x);
        row[2] = ffsl((long)x);
        row[3] = ffsll((long long)x);
        row[4] = cttz32false(x);
        row[5] = cttz64false(x);
        // Mask true/zero on both sides. Separately test the permitted choice
        // made by the O-core implementation. Clang is never asked for it.
        row[6] = (unsigned)x ? cttz32true(x) : ~0UL;
        row[7] = x ? cttz64true(x) : ~0UL;
#if CANDIDATE
        if ((!(unsigned)x && cttz32true(x) != 32) || (!x && cttz64true(x) != 64))
            return 85;
#endif
        if ((i % 512 == 511 || i + 1 == sizeof words / sizeof words[0]) &&
            emit(batch, sizeof batch[0] * (1 + i % 512)))
            return 81;
    }
    U work[2049];
    for (unsigned i = 0; i < sizeof lengths / sizeof lengths[0]; ++i) {
        U n = lengths[i];
        if (n > sizeof work / sizeof work[0])
            return 86;
        for (int order = -1; order <= 1; order += 2) {
            for (U j = 0; j < n; ++j)
                work[j] = words[j + 81 * i];
            __qsort_r(work, n, sizeof work[0], cmp, &order);
            if (emit(work, sizeof work[0] * n))
                return 82;
        }
    }
    B *p = 0;
    U old = 0;
    for (unsigned i = 0; i < sizeof sizes / sizeof sizes[0]; ++i) {
        U n = sizes[i], keep = n < old ? n : old;
        B *next = __libc_realloc(p, n);
        if (!next)
            return 83;
        p = next;
        if (emit(p, keep))
            return 84;
        for (U j = 0; j < n; ++j)
            p[j] = (B)(j * 97 + i * 59);
        old = n;
    }
    free(p);
    return 0;
}
