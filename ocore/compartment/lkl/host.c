/* Gate C1 host: load the verified compartment image holding the OKernel
 * Linux slot and the slotted Linux, write the four host gates, and enter it.
 * The host trusts nothing the compartment passes: the console gate writes
 * only buffers that lie wholly inside the compartment region.
 *
 * Usage: host IMAGE.bin SYMBOLS.txt   (exit status = the compartment's halt code,
 *        or 100 + signal if the compartment faults) */
#define _GNU_SOURCE
#include <setjmp.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <ucontext.h>
#include <time.h>
#include <unistd.h>

typedef uint64_t u64;
#define BASE 0x200000000000ULL
#define REGION (1ULL << 32)
#define GUARD (1ULL << 24)
#define IMAGE (BASE + 0x10000)
#define STACK_SIZE (1ULL << 20)
#define STACK_TOP (BASE + 0xF0000000ULL)
#define GATE_STACK_SIZE (256UL << 10)

u64 compart_base = BASE, compart_stack_top = STACK_TOP, compart_gate_address = IMAGE;
u64 host_saved_rsp, gate_saved_rsp, gate_stack_top;
static int halt_code = -1;
static u64 gate_calls[4];

u64 compart_enter(u64 function, u64 a0, u64 a1);
void compart_host_exit(void);
void host_gate_write_entry(void);
void host_gate_now_ns_entry(void);
void host_gate_halt_entry(void);
__asm__(
	".intel_syntax noprefix\n"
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
	"  ret\n"
	/* Gate entries: run the host function on the host's gate stack, then
	 * return to the compartment through a masked return (the return address
	 * sits on compartment memory, so it is not trusted). r14 and r15 are
	 * callee-saved in the host ABI, so host C code preserves them. The
	 * verifier refuses segment, x87 and vector state changes, so the only
	 * host-ABI state the compartment can change is the direction flag: clear
	 * it before any host code runs. */
	".macro HOST_GATE name, function\n"
	".globl \\name\n"
	"\\name:\n"
	"  cld\n"
	"  mov [rip+gate_saved_rsp], rsp\n"
	"  mov rsp, [rip+gate_stack_top]\n"
	"  call \\function\n"
	"  mov rsp, [rip+gate_saved_rsp]\n"
	/* Do not hand host values left in scratch registers back. */
	"  xor ecx, ecx\n xor edx, edx\n xor esi, esi\n xor edi, edi\n"
	"  xor r8d, r8d\n xor r9d, r9d\n xor r10d, r10d\n"
	"  pop r11\n"
	"  mov r14d, r11d\n"
	"  and r14d, -32\n"
	"  lea r11, [r15+r14]\n"
	"  jmp r11\n"
	".endm\n"
	"HOST_GATE host_gate_write_entry, host_write\n"
	"HOST_GATE host_gate_now_ns_entry, host_now_ns\n"
	".globl host_gate_halt_entry\n"
	"host_gate_halt_entry:\n"
	"  cld\n"
	"  mov rsp, [rip+gate_stack_top]\n"
	"  call host_halt\n"
	"  jmp compart_host_exit\n"
	".att_syntax prefix\n");

static int in_region(u64 address, u64 length)
{
	return address >= BASE && length <= REGION && address - BASE <= REGION - length;
}

void host_write(u64 buf, u64 len)
{
	gate_calls[1]++;
	if (!in_region(buf, len)) {
		static const char refused[] = "[host: refused console write outside the compartment]\n";
		if (write(1, refused, sizeof refused - 1) < 0)
			return;
		return;
	}
	const char *p = (const char *)buf;
	while (len) {
		ssize_t n = write(1, p, len);
		if (n <= 0)
			return;
		p += n;
		len -= (u64)n;
	}
}

unsigned long long host_now_ns(void)
{
	struct timespec ts;
	gate_calls[2]++;
	clock_gettime(CLOCK_MONOTONIC, &ts);
	return (unsigned long long)ts.tv_sec * 1000000000ULL + (unsigned long long)ts.tv_nsec;
}

void host_halt(int code)
{
	gate_calls[3]++;
	halt_code = code;
}

static sigjmp_buf fault_return;
static volatile int in_compartment;

static void on_fault(int sig, siginfo_t *info, void *context)
{
	ucontext_t *uc = context;
	if (!in_compartment) {
		signal(sig, SIG_DFL);
		raise(sig);
		return;
	}
	in_compartment = 0;
	char line[160];
	int n = snprintf(line, sizeof line, "[host: compartment fault, signal %d at %#llx, rip %#llx]\n", sig,
			 (unsigned long long)info->si_addr, (unsigned long long)uc->uc_mcontext.gregs[REG_RIP]);
	if (write(2, line, n) < 0)
		_exit(3);
	siglongjmp(fault_return, sig);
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

static void write_gate(u64 gate, void (*entry)(void))
{
	unsigned char *g = (unsigned char *)gate;
	u64 target = (u64)entry;
	g[0] = 0x49; g[1] = 0xbb; /* movabs r11, target */
	memcpy(g + 2, &target, 8);
	g[10] = 0x41; g[11] = 0xff; g[12] = 0xe3; /* jmp r11 */
}

int main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: host IMAGE.bin SYMBOLS.txt\n");
		return 2;
	}
	const char *syms = argv[2];
	setvbuf(stdout, NULL, _IONBF, 0);
	if (mmap((void *)(BASE - GUARD), REGION + 2 * GUARD, PROT_NONE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_NORESERVE | MAP_FIXED_NOREPLACE, -1, 0) == MAP_FAILED) {
		perror("reserve region");
		return 2;
	}
	u64 image_end = symbol(syms, "__compart_image_end");
	u64 text_end = symbol(syms, "__compart_text_end");
	if (text_end <= IMAGE || image_end < text_end || image_end > BASE + 0xE0000000ULL) {
		fprintf(stderr, "image layout outside the region\n");
		return 2;
	}
	u64 size = image_end - IMAGE;
	if (mmap((void *)IMAGE, size, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0)
	    == MAP_FAILED) {
		perror("map image");
		return 2;
	}
	FILE *f = fopen(argv[1], "rb");
	if (!f) { perror(argv[1]); return 2; }
	size_t got = fread((void *)IMAGE, 1, size, f);
	fclose(f);
	(void)got;
	write_gate(code_symbol(syms, "compart_gate", text_end), compart_host_exit);
	write_gate(code_symbol(syms, "compart_gate_write", text_end), host_gate_write_entry);
	write_gate(code_symbol(syms, "compart_gate_now_ns", text_end), host_gate_now_ns_entry);
	write_gate(code_symbol(syms, "compart_gate_halt", text_end), host_gate_halt_entry);
	mprotect((void *)IMAGE, (text_end - IMAGE + 4095) & ~4095ULL, PROT_READ | PROT_EXEC);
	if (mmap((void *)(STACK_TOP - STACK_SIZE), STACK_SIZE, PROT_READ | PROT_WRITE,
		 MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED, -1, 0) == MAP_FAILED) {
		perror("map stack");
		return 2;
	}
	char *gate_stack = aligned_alloc(16, GATE_STACK_SIZE);
	gate_stack_top = (u64)gate_stack + GATE_STACK_SIZE;
	stack_t alt = { .ss_sp = malloc(1 << 16), .ss_size = 1 << 16 };
	sigaltstack(&alt, NULL);
	struct sigaction sa = { 0 };
	sa.sa_sigaction = on_fault;
	sa.sa_flags = SA_SIGINFO | SA_ONSTACK | SA_NODEFER;
	signal(SIGPIPE, SIG_IGN); /* a closed stdout ends writes, not the host */
	sigaction(SIGSEGV, &sa, NULL);
	sigaction(SIGBUS, &sa, NULL);
	sigaction(SIGILL, &sa, NULL);
	sigaction(SIGTRAP, &sa, NULL);
	sigaction(SIGFPE, &sa, NULL);

	int sig = sigsetjmp(fault_return, 1);
	if (sig)
		return 100 + sig;
	in_compartment = 1;
	compart_enter(code_symbol(syms, "compart_start", text_end), 0, 0);
	in_compartment = 0;
	fprintf(stderr, "[host: compartment halted with %d; gate calls: write %llu, clock %llu, halt %llu]\n",
		halt_code, (unsigned long long)gate_calls[1], (unsigned long long)gate_calls[2],
		(unsigned long long)gate_calls[3]);
	return halt_code;
}
