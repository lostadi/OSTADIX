// Disjoint buffers only. Both upstream entries should return the destination.
// BAD injects one error after the hidden entry returns on a late, unaligned case.
typedef unsigned long size;
typedef unsigned char u8;
extern void *memcpy(void *, const void *, size);
extern void *__memcpy_fwd(void *, const void *, size);

enum { CAPACITY = 4160 };
static u8 src[CAPACITY] __attribute__((aligned(64)));
static u8 dst[CAPACITY] __attribute__((aligned(64)));
static const size larger[] = {255, 256, 257, 1023, 1024, 4095, 4096};

static u8 value(size i) {
    return (u8)((i * 59 + 7) ^ (i >> 3));
}

static int check(unsigned hidden, size off, size from, size n) {
    for (size i = 0; i < CAPACITY; ++i)
        dst[i] = 0xad;
    u8 *r = hidden ? __memcpy_fwd(dst + off, src + from, n)
                   : memcpy(dst + off, src + from, n);
    if (hidden && off == 29 && from == 19 && n == 4095) {
        if (BAD == 1) ++r;
        if (BAD == 2) dst[off + n - 1] ^= 1;
        if (BAD == 3) dst[off + n] ^= 1;
        if (BAD == 4) src[from] ^= 1;
    }
    if (r != dst + off) return 11;
    for (size i = 0; i < CAPACITY; ++i) {
        if (src[i] != value(i)) return 14;
        if (i >= off && i - off < n) {
            if (dst[i] != value(from + i - off)) return 12;
        } else if (dst[i] != 0xad) {
            return 13;
        }
    }
    return 0;
}

int probe(void) {
    size total = 0;
    for (size i = 0; i < CAPACITY; ++i)
        src[i] = value(i);
    for (unsigned hidden = 0; hidden < 2; ++hidden)
        for (size from = 16; from < 32; ++from)
            for (size off = 16; off < 32; ++off)
                for (size i = 0; i < 129 + sizeof larger / sizeof *larger; ++i) {
                    int status = check(hidden, off, from, i < 129 ? i : larger[i - 129]);
                    if (status) return status;
                    ++total;
                }
    return total == 69632 ? 0 : 16;
}
