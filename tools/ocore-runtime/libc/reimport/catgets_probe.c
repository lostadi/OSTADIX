#define _XOPEN_SOURCE 700
#include <errno.h>
#include <limits.h>
#include <nl_types.h>
#include <stdint.h>
#include <string.h>
#include <unistd.h>

_Static_assert(NL_SETMAX == 255 && NL_MSGMAX == 32767 && NL_TEXTMAX == 2048, "unexpected limits");
_Static_assert(ENOMSG == 42, "unexpected errno");
static const unsigned ids[] = {
    1, 2, 3, 7, 8, 15, 16, 31, 63, 127, 128, 254, 255, 256, 257, 511,
    512, 1023, 1024, 2047, 2048, 4095, 4096, 8191, 16384, 32766, 32767
};
static unsigned char output[65536];
static size_t used;
static int flush_output(void) {
    size_t at = 0;
    while (at < used) {
        ssize_t count = write(1, output + at, used - at);
        if (count <= 0) return -1;
        at += count;
    }
    used = 0;
    return 0;
}
static int emit(const void *p, size_t n) {
    if (used + n > sizeof output && flush_output()) return -1;
    memcpy(output + used, p, n);
    used += n;
    return 0;
}
int main(int argc, char **argv) {
    if (argc != 4) return 88;
    int *const slot = __errno_location();
    for (unsigned file = 0; file < 3; file++) {
        nl_catd catalog = catopen(argv[file + 1], 0);
        if (catalog == (nl_catd)-1) return 89;
        for (unsigned set = 1; set <= NL_SETMAX; set++)
            for (unsigned i = 0; i < sizeof ids / sizeof *ids; i++)
                for (unsigned pass = 0; pass < 2; pass++) {
                    char fallback[] = "fallback";
                    unsigned id = ids[i];
                    errno = pass ? 7 : 0;
                    const char *p = catgets(catalog, (int)set, (int)id, fallback);
                    int observed = errno;
                    if (!p || slot != __errno_location() || *slot != observed ||
                        memcmp(fallback, "fallback", sizeof fallback)) return 90;
                    uintptr_t off = p == fallback ? 0 : (uintptr_t)p - (uintptr_t)catalog;
                    size_t n = strnlen(p, NL_TEXTMAX);
                    if (n == NL_TEXTMAX || off > UINT32_MAX || (!off && p != fallback)) return 91;
                    uint32_t fields[] = {file, set, id, pass, (uint32_t)observed, (uint32_t)off, (uint32_t)n};
                    if (emit(fields, sizeof fields) || emit(p, n + 1)) return 92;
                }
        if (catclose(catalog) != 0) return 93;
    }
    return flush_output() ? 94 : 0;
}
