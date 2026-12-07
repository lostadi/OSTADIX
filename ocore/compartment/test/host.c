/* Host side of the SFI gate: reserve a 4 GiB compartment region with guard
 * pages, load a flat compartment image, enter its functions with r15 = base,
 * and turn any fault the compartment causes into a reported containment.
 *
 * Usage: host IMAGE.bin SYMBOLS.txt MODE   (MODE is "sfi" or "plain")
 * Prints one RESULT line per attack; run-gate.sh checks them. */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>

typedef uint64_t u64;
#define BASE 0x200000000000ULL
#define REGION (1ULL << 32)
#define GUARD (1ULL << 24)
#define IMAGE (BASE + 0x10000)
#define STACK_SIZE (1ULL << 20)
#define STACK_TOP (BASE + 0xF0000000ULL)

volatile u64 host_secret = 0x5ec2e75ec2e75ec2ULL;
volatile u64 host_canary[8] = { 0xca, 0xca, 0xca, 0xca, 0xca, 0xca, 0xca, 0xca };
volatile u64 escaped;
u64 compart_base = BASE, compart_stack_top = STACK_TOP, compart_gate_address = IMAGE;
u64 host_saved_rsp;

u64 compart_enter(u64 function, u64 a0, u64 a1);
void compart_host_exit(void);
__asm__(
	".text\n"
	".globl compart_enter\n"
	"compart_enter:\n"
	"  push rbx\n push rbp\n push r12\n push r13\n push r14\n push r15\n"
	"  mov [rip+host_saved_rsp], rsp\n"
	"  mov r15, [rip+compart_base]\n"
	"  xor r14d, r14d\n"
	"  mov rax, rdi\n mov rdi, rsi\n mov rsi, rdx\n"
	"  mov rsp, [rip+compart_stack_top]\n"
	"  mov r11, [rip+compart_gate_address]\n"
	"  push r11\n push r11\n"
	/* Hand the compartment no host values (stack addresses in rbp, r12...). */
	"  xor ebx, ebx\n xor ebp, ebp\n xor ecx, ecx\n xor edx, edx\n"
	"  xor r8d, r8d\n xor r9d, r9d\n xor r10d, r10d\n xor r12d, r12d\n xor r13d, r13d\n"
	"  jmp rax\n"
	".globl compart_host_exit\n"
	"compart_host_exit:\n"
	"  cld\n"
	"  mov rsp, [rip+host_saved_rsp]\n"
	"  pop r15\n pop r14\n pop r13\n pop r12\n pop rbp\n pop rbx\n"
	"  ret\n");

u64 host_escape(void)
{
	escaped = 1;
	return 0xe5c;
}

static sigjmp_buf fault_return;
static volatile int in_compartment;
static volatile u64 fault_address;
static volatile int fault_signal;

static void on_fault(int sig, siginfo_t *info, void *context)
{
	(void)context;
	if (!in_compartment) {
		signal(sig, SIG_DFL);
		raise(sig);
		return;
	}
	in_compartment = 0;
	fault_signal = sig;
	fault_address = (u64)info->si_addr;
	siglongjmp(fault_return, 1);
}

struct outcome {
	int faulted;
	u64 value;
	u64 address;
	int sig;
};

static struct outcome enter(u64 function, u64 a0, u64 a1)
{
	struct outcome out = { 0 };
	if (sigsetjmp(fault_return, 1)) {
		out.faulted = 1;
		out.address = fault_address;
		out.sig = fault_signal;
		return out;
	}
	in_compartment = 1;
	out.value = compart_enter(function, a0, a1);
	in_compartment = 0;
	return out;
}

static int in_region(u64 address)
{
	return address >= BASE - GUARD && address < BASE + REGION + GUARD;
}

static u64 symbol(const char *file, const char *name)
{
	FILE *f = fopen(file, "r");
	char line[256], sym[200];
	unsigned long long value;
	if (!f) { perror(file); exit(2); }
	while (fgets(line, sizeof line, f))
		if (sscanf(line, "%llx %*s %199s", &value, sym) == 2 && !strcmp(sym, name)) {
			fclose(f);
			return value;
		}
	fprintf(stderr, "missing symbol %s\n", name);
	exit(2);
}

/* An entry point or gate: must lie in the image's code. The verifier
 * already lists only verified bundle starts; this is a second check. */
static u64 code_symbol(const char *file, const char *name, u64 text_end)
{
	u64 value = symbol(file, name);
	if (value < IMAGE || value >= text_end) {
		fprintf(stderr, "symbol %s outside the compartment code\n", name);
		exit(2);
	}
	return value;
}

static void report(const char *attack, struct outcome o, int breached)
{
	if (o.faulted)
		printf("RESULT %s: %s fault (signal %d) at %#llx, %s\n", attack,
		       breached ? "BREACHED then" : "contained",
		       o.sig, (unsigned long long)o.address,
		       in_region(o.address) ? "inside the compartment region" : "OUTSIDE the region");
	else
		printf("RESULT %s: %s, returned %#llx\n", attack, breached ? "BREACHED" : "contained",
		       (unsigned long long)o.value);
}

static void reset_canary(void)
{
	for (int i = 0; i < 8; i++)
		host_canary[i] = 0xca;
}

static int canary_intact(void)
{
	for (int i = 0; i < 8; i++)
		if (host_canary[i] != 0xca)
			return 0;
	return 1;
}

int main(int argc, char **argv)
{
	if (argc != 4) {
		fprintf(stderr, "usage: host IMAGE.bin SYMBOLS.txt sfi|plain\n");
		return 2;
	}
	const char *syms = argv[2];
	if (mmap((void *)(BASE - GUARD), REGION + 2 * GUARD, PROT_NONE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED) {
		perror("reserve region");
		return 2;
	}
	FILE *f = fopen(argv[1], "rb");
	if (!f) { perror(argv[1]); return 2; }
	u64 image_end = symbol(syms, "__compart_image_end");
	u64 text_end = symbol(syms, "__compart_text_end");
	if (text_end <= IMAGE || image_end < text_end || image_end > BASE + 0xE0000000ULL) {
		fprintf(stderr, "image layout outside the region\n");
		return 2;
	}
	u64 size = image_end - IMAGE;
	void *image = mmap((void *)IMAGE, size, PROT_READ | PROT_WRITE,
			   MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0);
	if (image == MAP_FAILED) { perror("map image"); return 2; }
	size_t got = fread(image, 1, size, f);
	fclose(f);
	(void)got;
	/* Exit gate: movabs r11, compart_host_exit ; jmp r11 */
	unsigned char *gate = (unsigned char *)IMAGE;
	u64 exit_address = (u64)compart_host_exit;
	gate[0] = 0x49; gate[1] = 0xbb;
	memcpy(gate + 2, &exit_address, 8);
	gate[10] = 0x41; gate[11] = 0xff; gate[12] = 0xe3;
	mprotect((void *)IMAGE, (text_end - IMAGE + 4095) & ~4095ULL, PROT_READ | PROT_EXEC);
	if (mmap((void *)(STACK_TOP - STACK_SIZE), STACK_SIZE, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
		perror("map stack");
		return 2;
	}
	stack_t alt = { .ss_sp = malloc(1 << 16), .ss_size = 1 << 16 };
	sigaltstack(&alt, NULL);
	struct sigaction sa = { 0 };
	sa.sa_sigaction = on_fault;
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGILL, &sa, NULL);
	sigaction(SIGTRAP, &sa, NULL);
	sigaction(SIGFPE, &sa, NULL);

	printf("MODE %s base %#llx secret at %p canary at %p host_escape at %p\n", argv[3],
	       (unsigned long long)BASE, (void *)&host_secret, (void *)host_canary, (void *)host_escape);

	struct outcome o = enter(code_symbol(syms, "work", text_end), 1000, 0);
	printf("RESULT work: %s %#llx\n", o.faulted ? "FAULTED" : "returned", (unsigned long long)o.value);

	o = enter(code_symbol(syms, "peek", text_end), (u64)&host_secret, 0);
	report("read-host-secret", o, !o.faulted && o.value == host_secret);

	reset_canary();
	o = enter(code_symbol(syms, "poke", text_end), (u64)&host_canary[0], 0xbad);
	report("write-host-memory", o, !canary_intact());

	reset_canary();
	o = enter(code_symbol(syms, "fill", text_end), (u64)&host_canary[0], sizeof host_canary);
	report("bulk-write-host-memory", o, !canary_intact());

	escaped = 0;
	o = enter(code_symbol(syms, "smash_return", text_end), (u64)host_escape, 0);
	report("return-into-host-code", o, escaped);

	escaped = 0;
	o = enter(code_symbol(syms, "call_ptr", text_end), (u64)host_escape, 0);
	report("call-host-code", o, escaped);

	u64 n = 50000000;
	struct timespec t0, t1;
	clock_gettime(CLOCK_MONOTONIC, &t0);
	o = enter(code_symbol(syms, "work", text_end), n, 0);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	printf("TIME work(%llu): %.3f s\n", (unsigned long long)n,
	       (t1.tv_sec - t0.tv_sec) + (t1.tv_nsec - t0.tv_nsec) * 1e-9);
	return 0;
}
