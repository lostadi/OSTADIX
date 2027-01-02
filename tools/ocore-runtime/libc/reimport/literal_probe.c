/* Freestanding Linux observer for original musl __procfdname, insque and remque.
   The driver prepends the conformance harness syscall and appends _start. */
extern void __procfdname(char *, unsigned);
extern void insque(void *, void *);
extern void remque(void *);
struct node {
    struct node *next;
    struct node *prev;
};
_Static_assert(sizeof(struct node) == 16 && _Alignof(struct node) == 8, "expected LP64 nodes");
_Static_assert(sizeof(unsigned) == 4, "expected 32-bit unsigned");
static const unsigned fds[] = {
#include "fds.inc"
};
#if defined(__x86_64__)
enum { write_nr = 1 };
#else
enum { write_nr = 64 };
#endif
static int emit(const void *p, u64 n) {
    const char *data = p;
    while (n) {
        u64 written = syscall3(write_nr, 1, (u64)data, n);
        if (!written || written > n)
            return 1;
        n -= written;
        data += written;
    }
    return 0;
}
static unsigned index_of(struct node *n, struct node *p) {
    if (!p)
        return 8;
    for (unsigned i = 0; i < 8; ++i)
        if (p == n + i)
            return i;
    return 9;
}
static int trace(unsigned layout, unsigned count, unsigned pred, unsigned phase, struct node *n) {
    if (n[8].next != n + 8 || n[8].prev != n + 8)
        return 1;
    unsigned result[20];
    result[0] = layout;
    result[1] = count;
    result[2] = pred;
    result[3] = phase;
    for (unsigned i = 0; i < 8; ++i) {
        result[4 + 2 * i] = index_of(n, n[i].next);
        result[5 + 2 * i] = index_of(n, n[i].prev);
    }
    return emit(result, sizeof result);
}
/* Exercise both 16-byte and 8-byte object addresses. Unlinked nodes use
   self-pointers, so a missed null store is observable. */
static int nodes(struct node *n, unsigned layout) {
    if (((u64)n & 15u) != layout * 8)
        return 88;
    for (unsigned count = 0; count <= 7; ++count) {
        for (unsigned k = 0; k < (count ? count : 1); ++k) {
            for (unsigned i = 0; i < 9; ++i) {
                n[i].next = i < count ? (i + 1 < count ? n + i + 1 : 0) : n + i;
                n[i].prev = i < count ? (i ? n + i - 1 : 0) : n + i;
            }
            insque(n + 7, count ? n + k : 0);
            if (trace(layout, count, k, 0, n))
                return 91;
            remque(n + 7);
            if (trace(layout, count, k, 1, n))
                return 92;
            if (count) {
                remque(n + k);
                if (trace(layout, count, k, 2, n))
                    return 93;
            }
        }
    }
    return 0;
}
int conformance_main(void) {
    _Alignas(16) unsigned char buffer[64];
    for (unsigned i = 0; i < sizeof fds / sizeof *fds; ++i)
        for (unsigned off = 0; off < 32; ++off) {
            unsigned fd = fds[i];
            for (unsigned j = 0; j < 64; ++j)
                buffer[j] = (unsigned char)(0x81u + (i * 7u + off * 13u + j * 23u) % 127u);
            __procfdname((char *)buffer + off, fd);
            unsigned header[2] = {fd, off};
            if (emit(header, sizeof header) || emit(buffer, sizeof buffer))
                return 90;
        }
    _Alignas(16) struct node even[9];
    struct shifted {
        u64 pad;
        struct node n[9];
    };
    _Alignas(16) struct shifted odd;
    int code = nodes(even, 0);
    return code ? code : nodes(odd.n, 1);
}
