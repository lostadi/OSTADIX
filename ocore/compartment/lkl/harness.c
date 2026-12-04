/*
 * Gate C1 harness: the S2-hosted harness, run inside a compiler-enforced
 * compartment together with the slot (okslot.c) and the slotted Linux.
 *
 * Everything here is compartment code. The platform's three operations are
 * the host gates in gate.S; the arena and boot stack are compartment memory.
 * The checks and markers are the same as harness_hosted.c, so the S2-hosted
 * gate's markers prove the same behaviour with Linux confined.
 */
#include "okslot.h"

#define ARENA_SIZE (96UL << 20)
#define BOOT_STACK_SIZE (256UL << 10)

static char arena[ARENA_SIZE] __attribute__((aligned(4096)));
char boot_stack[BOOT_STACK_SIZE] __attribute__((aligned(16)));

/* Host gates (gate.S); the loader fills them in after verification. */
void compart_gate_write(const char *buf, okslot_size len);
unsigned long long compart_gate_now_ns(void);
void compart_gate_halt(int code);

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
		.write = compart_gate_write,
		.now_ns = compart_gate_now_ns,
		.halt = compart_gate_halt,
		.memory_base = arena,
		.memory_size = ARENA_SIZE,
		.boot_stack_base = boot_stack,
		.boot_stack_size = BOOT_STACK_SIZE,
	};
	if (okslot_init(&p)) {
		okslot_printf("OKSLOT compartment: init FAILED\n");
		return 2;
	}
	okslot_printf("OKSLOT compartment: %d of 40 host operations installed\n", okslot_installed_ops());
	if (okslot_boot("mem=48M loglevel=8") != 0) {
		okslot_printf("OKSLOT compartment: boot FAILED\n");
		return 3;
	}

	struct utsname_linux u;
	long params[6] = { (long)&u };
	long r = okslot_syscall(LKL_NR_UNAME, params);
	if (r != 0) {
		okslot_printf("OKSLOT compartment: uname FAILED %ld\n", r);
		return 4;
	}
	okslot_printf("OKSLOT compartment: forwarded uname -> %s %s %s\n", u.sysname, u.release, u.machine);
	long noparams[6] = { 0 };
	okslot_printf("OKSLOT compartment: forwarded getpid -> %ld\n", okslot_syscall(LKL_NR_GETPID, noparams));
	/* Timer soak: a forwarded 2-second nanosleep keeps Linux's tick timer
	 * firing about 200 times; slot heap use must not grow with it. */
	unsigned long before = okslot_heap_in_use();
	long ts[2] = { 2, 0 };
	long sleep_params[6] = { (long)ts, 0 };
	long sr = okslot_syscall(LKL_NR_NANOSLEEP, sleep_params);
	unsigned long after = okslot_heap_in_use();
	okslot_printf("OKSLOT compartment: forwarded nanosleep(2s) -> %ld, slot heap %lu -> %lu bytes\n", sr, before, after);
	if (sr != 0 || after > before + 65536) {
		okslot_printf("OKSLOT compartment: timer soak FAILED\n");
		return 5;
	}
	/* Confused deputy: ask the host to print host memory. The gate must
	 * refuse a buffer outside the compartment region. */
	compart_gate_write((const char *)0x401000UL, 16);
	/* Crossing cost: time a burst of clock-gate round trips. */
	unsigned long long t0 = compart_gate_now_ns();
	for (int i = 0; i < 1000000; i++)
		compart_gate_now_ns();
	unsigned long long t1 = compart_gate_now_ns();
	okslot_printf("OKSLOT compartment: host gate round trip %llu ns (clock read included)\n",
		      (t1 - t0) / 1000000);
	long h = okslot_halt();
	okslot_printf("OKSLOT compartment: halt -> %ld\n", h);
	okslot_printf("OKSLOT compartment: PASS\n");
	return 0;
}

