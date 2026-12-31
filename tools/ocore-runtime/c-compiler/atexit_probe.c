/* Freestanding registration oracle. This mock never invokes or saves callbacks. */
typedef void (*callback)(void);
typedef void (*erased)(void *);
extern int atexit(callback);
void *__dso_handle;
static unsigned char first, second;

struct observation {
  unsigned calls, callback, nonnull_argument, handle;
  int result;
  unsigned invoked;
};
static volatile struct observation log[8];
static volatile struct observation *volatile active;
static volatile unsigned invoked;
static volatile int response, change;
_Static_assert(sizeof(int) == 4 && sizeof(void *) == 8 && sizeof(log) == 192, "unexpected ABI");

static void left(void) { invoked += 1; }
static void right(void) { invoked += 2; }

int __cxa_atexit(erased fn, void *arg, void *handle) {
  ++active->calls;
  active->callback = fn == (erased)left ? 1 : fn == (erased)right ? 2 : 3;
  active->nonnull_argument = arg != 0;
  active->handle = handle == &first ? 1 : handle == &second ? 2 : handle ? 3 : 0;
  return response ^ change;
}

static void check(unsigned slot, callback fn, void *token, int value) {
  active = &log[slot];
  __dso_handle = token;
  response = value;
  log[slot].result = atexit(fn);
  log[slot].invoked = invoked;
}

volatile struct observation *exercise(unsigned long argc) {
  /* A second invocation deliberately changes only the mock provider reply. */
  change = argc == 2;
  check(0, left, &first, 0);
  check(1, left, &second, 1);
  check(2, right, &second, -1);
  check(3, right, 0, -2147483647 - 1);
  check(4, left, 0, 2147483647);
  check(5, right, &first, -91);
  check(6, left, &first, 305419896);
  check(7, right, &second, -70001);
  return log;
}

/* Enter with the Linux process stack. Write the fixed records to fd 1 and
   exit directly. The independent reader requires all 192 bytes exactly. */
__asm__(".text\n.globl _start\n.type _start,@function\n_start:\n"
#if defined(__x86_64__)
        "endbr64\nmov (%rsp),%rdi\ncall exercise\nmov %rax,%rsi\n"
        "mov $1,%edi\nmov $192,%edx\nmov $1,%eax\nsyscall\n"
        "xor %edi,%edi\nmov $60,%eax\nsyscall\nud2\n"
#elif defined(__aarch64__)
        "ldr x0,[sp]\nbl exercise\nmov x1,x0\n"
        "mov x0,#1\nmov x2,#192\nmov x8,#64\nsvc #0\n"
        "mov x0,#0\nmov x8,#93\nsvc #0\nbrk #0\n"
#elif defined(__riscv) && __riscv_xlen == 64
        "ld a0,0(sp)\ncall exercise\nmv a1,a0\n"
        "li a0,1\nli a2,192\nli a7,64\necall\n"
        "li a0,0\nli a7,93\necall\nunimp\n"
#else
#error unsupported target
#endif
        ".size _start,.-_start\n");
