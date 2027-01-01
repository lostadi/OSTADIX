/* Freestanding observations for a disposable child. No signal state is
   changed. The guard in this fixture belongs only to the test process. */
typedef unsigned long U;
typedef unsigned char Byte;
struct Input {
    U signal, empty_result, add_result, mask_result, guard, mutation, stage;
};
struct Row {
    U index, initial, final, calls, argument, how, path, result;
    Byte state[128];
};
_Static_assert(sizeof(U) == 8 && sizeof(struct Row) == 192, "LP64 trace");
_Static_assert(sizeof(struct Input) == 56, "input size");
extern const struct Input cases[];
extern int observed_call(int);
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
static const struct Input *current;
static struct Row *row;
static Byte *buffer;

static void visit(unsigned stage) {
    row->calls = row->calls * 16 + stage;
    if (current->stage == stage)
        GUARD ^= current->mutation;
}

/* Distinct return codes, whole-buffer writes and post-call checks reveal
   the exact order, pointer identity and lifetime of the stack object. */
int observe_empty(Byte *set) {
    if (row->calls || !set || ((U)set & 7))
        invalid();
    buffer = set;
    for (unsigned i = 0; i != 128; ++i)
        set[i] = (Byte)(current->guard + i * 29);
    visit(1);
    return (int)current->empty_result;
}

int observe_add(Byte *set, int sig) {
    if (row->calls != 1 || set != buffer)
        invalid();
    for (unsigned i = 0; i != 128; ++i) {
        if (set[i] != (Byte)(current->guard + i * 29))
            invalid();
        set[i] ^= (Byte)((unsigned)sig + 3 * i);
        row->state[i] = set[i];
    }
    row->argument = (U)(long)sig;
    visit(2);
    return (int)current->add_result;
}

int observe_mask(int op, const Byte *set, Byte *old) {
    if (row->calls != 0x12 || set != buffer || old)
        invalid();
    for (unsigned i = 0; i != 128; ++i)
        if (row->state[i] != set[i])
            invalid();
    row->how = (U)(long)op;
    visit(3);
    return (int)current->mask_result;
}

_Noreturn void observe_failure(void) {
    if (!row || !current || !current->stage || row != rows)
        invalid();
    row->calls = row->calls * 16 + 4;
    row->final = GUARD;
    row->path = 2;
    finish(97, row, sizeof(*row));
}

_Noreturn void run(const char *mode) {
    if (!mode || mode[0] < '0' || mode[0] > '5' || mode[1])
        invalid();
    unsigned scenario = mode[0] - '0';
    unsigned n = scenario ? 1 : BASELINES;
    for (unsigned i = 0; i < n; ++i) {
        unsigned index = scenario ? BASELINES + scenario - 1 : i;
        current = &cases[index];
        row = &rows[i];
        row->index = index;
        row->initial = GUARD = current->guard;
        row->how = row->result = ~0UL;
        int result = observed_call((int)current->signal);
        row->result = (U)(long)result;
        row->final = GUARD;
        row->path = 1;
    }
    finish(0, rows, n * sizeof(*row));
}
