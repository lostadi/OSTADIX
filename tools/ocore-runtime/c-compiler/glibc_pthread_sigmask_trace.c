/* Freestanding, single-threaded child. Each case sets and queries its own
   Linux mask. No signal is raised and no other process is addressed. */
typedef unsigned long U;
typedef unsigned char Byte;
struct Set { U words[16]; };
struct Input {
    U initial, how, bits, flags, guard;
};
struct Row {
    U index, before, after, result, initial_guard, final_guard;
    struct Set input, output;
};
_Static_assert(sizeof(struct Input) == 40 && sizeof(struct Row) == 304
               && sizeof(struct Set) == 128 && _Alignof(struct Set) == 8, "LP64 trace");
extern const struct Input cases[];
extern int observed_call(int, const struct Set *, struct Set *);
extern long raw_mask(int, const U *, U *);
extern _Noreturn void finish(U status, const void *bytes, U length);
extern _Noreturn void invalid(void);

#if defined(__x86_64__)
volatile U fixture_fs[16] __attribute__((aligned(64)));
#define GUARD fixture_fs[5]
#else
volatile U __stack_chk_guard;
#define GUARD __stack_chk_guard
#endif

static struct Row rows[BASELINES];
static struct Row *row;

/* The original RV64 Clang object calls this provider for the glibc local
   copy. The implementation here only covers this diagnostic workload. */
void *observe_copy(void *dst, const void *src, U length) {
    if (src != &row->input || length != sizeof(struct Set) || !dst ||
        ((U)dst & 7) || ((U)dst >= (U)rows && (U)dst < (U)(rows + BASELINES)))
        invalid();
    for (U i = 0; i < length; ++i)
        ((Byte *)dst)[i] = ((const Byte *)src)[i];
    return dst;
}

_Noreturn void observe_failure(void) {
    finish(97, row, sizeof(*row));
}

_Noreturn void run(const char *mode) {
    if (mode && mode[0] == '1' && !mode[1]) {
        /* Direct kernel boundary probe, no call to the glibc implementation. */
        static const unsigned signals[] = {9,10,12,14,19,31,32,33,34,35,36,37,38,39,40,41,42,43,44,45,46,47,48,49,50,51,52,53,54,55,56,57,58,59,60,61,62,63,64};
        U observed[sizeof(signals) / sizeof(*signals)];
        for (unsigned i = 0; i < sizeof(signals) / sizeof(*signals); ++i) {
            const U mask = 1UL << (signals[i]-1);
            if (raw_mask(2, &mask, 0) || raw_mask(0, 0, &observed[i]))
                invalid();
        }
        finish(0, observed, sizeof(observed));
    }
    if (!mode || mode[0] != '0' || mode[1])
        invalid();
    for (unsigned i = 0; i < BASELINES; ++i) {
        const struct Input *test = &cases[i];
        row = &rows[i];
        row->index = i;
        row->initial_guard = GUARD = test->guard;
        for (unsigned j = 0; j < 16; ++j) {
            U tag = test->guard ^ (0x0102030405060708UL * (j + 1)) ^ i;
            row->input.words[j] = tag;
            row->output.words[j] = ~tag;
        }
        row->input.words[0] = test->bits;
        if (raw_mask(2, &test->initial, 0) || raw_mask(0, 0, &row->before))
            invalid();
        int result = observed_call((int)test->how, test->flags & 1 ? &row->input : 0,
                                   test->flags & 2 ? &row->output : 0);
        row->result = (U)(long)result;
        row->final_guard = GUARD;
        if (raw_mask(0, 0, &row->after))
            invalid();
    }
    finish(0, rows, sizeof(rows));
}
