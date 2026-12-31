/* Freestanding caller fixture. The aligned storage is deliberately larger than
 * the save areas of the selected musl providers. This is not a libc header. */
typedef struct { _Alignas(16) unsigned long long slots[48]; } jump;
extern int _setjmp(jump *) __attribute__((returns_twice));
extern void clobber(jump *, int) __attribute__((noreturn));

static volatile unsigned completed;
static volatile unsigned cookie;

__attribute__((noinline, noreturn)) void recurse(jump *inner, unsigned depth) {
    volatile unsigned long local[16];
    local[depth & 15] = depth;
    if (depth > 0) recurse(inner, depth - 1);
    cookie = 0x13579bdf;
    clobber(inner, 0);
}

__attribute__((noinline)) int nested(jump *outer) {
    jump inner;
    /* A four-byte alloca followed by an eight-byte parallel PHI spill. */
    volatile unsigned n = 33;
    switch (_setjmp(&inner)) {
        case 0:
            n = 73;
            recurse(&inner, 127);
        case 1:
            if (n != 73 || cookie != 0x13579bdf) return 22;
            n = 87;
            clobber(&inner, -9);
        case -9:
            if (n != 87) return 23;
            completed++;
            clobber(outer, (-2147483647 - 1));
        default:
            return 24;
    }
}

int test(void) {
    jump outer;
    volatile unsigned long long alive = 0x1122334455667788ULL;
    switch (_setjmp(&outer)) {
        case 0:
            alive = 0xdeadbeef99999999ULL;
            return nested(&outer);
        case (-2147483647 - 1):
            if (alive != 0xdeadbeef99999999ULL || completed != 1) return 25;
            completed++;
            clobber(&outer, 2147483647);
        case 2147483647:
            if (alive != 0xdeadbeef99999999ULL || completed != 2) return 26;
            return 0;
        default:
            return 27;
    }
}
