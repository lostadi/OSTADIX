/*
 * Self-containment harness for the OKernel Linux slot.
 *
 * Runs the slot and the slotted Linux as one static process with no libc,
 * no pthreads and no signals: the platform below uses only three raw
 * system calls of the host (write, clock_gettime, exit_group). If Linux
 * boots and answers a forwarded uname here, the slot itself supplies
 * every thread, lock, timer and allocation Linux needs, which is the
 * property O-core relies on in boot mode 36.
 */
#include "okslot.h"

#define ARENA_SIZE (96UL << 20)
#define BOOT_STACK_SIZE (256UL << 10)

static char arena[ARENA_SIZE] __attribute__((aligned(4096)));
static char boot_stack[BOOT_STACK_SIZE] __attribute__((aligned(16)));

#if defined(__riscv) && __riscv_xlen == 64
#define HOST_WRITE 64
#define HOST_CLOCK_GETTIME 113
#define HOST_EXIT_GROUP 94
static long sys3(long n, long a, long b, long c)
{
	register long a0 __asm__("a0") = a;
	register long a1 __asm__("a1") = b;
	register long a2 __asm__("a2") = c;
	register long a7 __asm__("a7") = n;
	__asm__ volatile("ecall" : "+r"(a0) : "r"(a1), "r"(a2), "r"(a7) : "memory");
	return a0;
}
#elif defined(__x86_64__)
#define HOST_WRITE 1
#define HOST_CLOCK_GETTIME 228
#define HOST_EXIT_GROUP 231
static long sys3(long n, long a, long b, long c)
{
	long r;
	__asm__ volatile("syscall"
			 : "=a"(r)
			 : "a"(n), "D"(a), "S"(b), "d"(c)
			 : "rcx", "r11", "memory");
	return r;
}
#else
#error "unsupported hosted slot architecture"
#endif

static void host_write(const char *buf, okslot_size len)
{
	while (len) {
		long n = sys3(HOST_WRITE, 1, (long)buf, (long)len);
		if (n <= 0)
			return;
		buf += n;
		len -= (okslot_size)n;
	}
}

static unsigned long long host_now_ns(void)
{
	struct {
		long sec, nsec;
	} ts;
	sys3(HOST_CLOCK_GETTIME, 1 /* CLOCK_MONOTONIC */, (long)&ts, 0);
	return (unsigned long long)ts.sec * 1000000000ULL + (unsigned long long)ts.nsec;
}

static void host_halt(int code)
{
	sys3(HOST_EXIT_GROUP, code, 0, 0);
	for (;;)
		;
}

struct utsname_linux {
	char sysname[65], nodename[65], release[65], version[65], machine[65], domainname[65];
};

/* asm-generic system call numbers used by ARCH=lkl. */
#define LKL_NR_UNAME 160
#define LKL_NR_GETPID 172
#define LKL_NR_NANOSLEEP 101

int harness_main(void)
{
	struct okslot_platform p = {
		.write = host_write,
		.now_ns = host_now_ns,
		.halt = host_halt,
		.memory_base = arena,
		.memory_size = ARENA_SIZE,
		.boot_stack_base = boot_stack,
		.boot_stack_size = BOOT_STACK_SIZE,
	};
	if (okslot_init(&p)) {
		okslot_printf("OKSLOT hosted: init FAILED\n");
		return 2;
	}
	okslot_printf("OKSLOT hosted: %d of 40 host operations installed\n", okslot_installed_ops());
	if (okslot_boot("mem=48M loglevel=8") != 0) {
		okslot_printf("OKSLOT hosted: boot FAILED\n");
		return 3;
	}

	struct utsname_linux u;
	long params[6] = { (long)&u };
	long r = okslot_syscall(LKL_NR_UNAME, params);
	if (r != 0) {
		okslot_printf("OKSLOT hosted: uname FAILED %ld\n", r);
		return 4;
	}
	okslot_printf("OKSLOT hosted: forwarded uname -> %s %s %s\n", u.sysname, u.release, u.machine);
	long noparams[6] = { 0 };
	okslot_printf("OKSLOT hosted: forwarded getpid -> %ld\n", okslot_syscall(LKL_NR_GETPID, noparams));
	/* Timer soak: a forwarded 2-second nanosleep keeps Linux's tick timer
	 * firing about 200 times; slot heap use must not grow with it. */
	unsigned long before = okslot_heap_in_use();
	long ts[2] = { 2, 0 };
	long sleep_params[6] = { (long)ts, 0 };
	long sr = okslot_syscall(LKL_NR_NANOSLEEP, sleep_params);
	unsigned long after = okslot_heap_in_use();
	okslot_printf("OKSLOT hosted: forwarded nanosleep(2s) -> %ld, slot heap %lu -> %lu bytes\n", sr, before, after);
	if (sr != 0 || after > before + 65536) {
		okslot_printf("OKSLOT hosted: timer soak FAILED\n");
		return 5;
	}
	long h = okslot_halt();
	okslot_printf("OKSLOT hosted: halt -> %ld\n", h);
	okslot_printf("OKSLOT hosted: PASS\n");
	return 0;
}

/* Entry: switch to the known boot stack so thread_stack() can report it. */
#ifdef __riscv
__asm__(".text\n"
	".globl _start\n"
	"_start:\n"
	"  .option push\n"
	"  .option norelax\n"
	"  lla gp, __global_pointer$\n"
	"  lla sp, boot_stack_top\n"
	"  .option pop\n"
	"  call harness_main\n"
	"  li a7, 94\n"
	"  ecall\n"
	"  unimp\n");
#else
__asm__(".globl _start\n"
	"_start:\n"
	"  leaq boot_stack_top(%rip), %rsp\n"
	"  andq $-16, %rsp\n"
	"  call harness_main\n"
	"  movl %eax, %edi\n"
	"  movl $231, %eax\n"
	"  syscall\n"
	"  ud2\n");
#endif

__asm__(".set boot_stack_top, boot_stack + 262144\n");
