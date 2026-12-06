/* OpenSBI/QEMU virt platform for a single RV64 supervisor Linux slot. */
#include "../okslot.h"

extern unsigned char rv_kernel_stack_bottom[], rv_kernel_stack_top[];
extern void rv_arch_putc(unsigned long ch);
extern void rv_arch_shutdown(unsigned long reason) __attribute__((noreturn));

static unsigned char arena[96UL << 20] __attribute__((aligned(4096)));
static unsigned int timebase;
static unsigned char boot_seed[16];
static unsigned long seed_used = sizeof(boot_seed);

static unsigned int be32(const unsigned char *p)
{
	return ((unsigned int)p[0] << 24) | ((unsigned int)p[1] << 16) |
	       ((unsigned int)p[2] << 8) | p[3];
}

static const unsigned char *terminator(const unsigned char *p, const unsigned char *end)
{
	while (p < end && *p)
		p++;
	return p;
}

static int name_is(const unsigned char *p, const char *name)
{
	while (*name && *p == (unsigned char)*name) {
		p++;
		name++;
	}
	return !*name && !*p;
}

/* The firmware supplies a readable DTB. Walk the header's bounded v17
 * structure and strings blocks, accepting these properties at exact paths. */
static int read_boot_fdt(const unsigned char *dtb)
{
	if (!dtb || ((unsigned long)dtb & 7) || be32(dtb) != 0xd00dfeed)
		return -1;
	unsigned long total = be32(dtb + 4), structure = be32(dtb + 8);
	unsigned long strings = be32(dtb + 12), reserved = be32(dtb + 16);
	unsigned long names_size = be32(dtb + 32), tree_size = be32(dtb + 36);
	if (total < 40 || total > 0x7fffffff || be32(dtb + 20) != 17 ||
	    be32(dtb + 24) > 17 || reserved < 40 || (reserved & 7) ||
	    structure < reserved + 16 || (structure & 3) || (tree_size & 3) ||
	    strings < structure + tree_size || strings + names_size > total)
		return -1;
	/* The reserve map ends at the first all-zero address/size pair. */
	while (reserved + 16 <= structure &&
	       (be32(dtb + reserved) || be32(dtb + reserved + 4) ||
	        be32(dtb + reserved + 8) || be32(dtb + reserved + 12)))
		reserved += 16;
	if (reserved + 16 > structure)
		return -1;

	const unsigned char *p = dtb + structure, *end = p + tree_size;
	const unsigned char *names = dtb + strings, *seed = 0;
	unsigned int frequency = 0, depth = 0;
	int root_seen = 0, in_chosen = 0, in_cpus = 0;
	while (end - p >= 4) {
		unsigned int token = be32(p);
		p += 4;
		if (token == 1) { /* FDT_BEGIN_NODE */
			const unsigned char *nul = terminator(p, end);
			if (nul == end || (!depth && (*p || root_seen)))
				return -1;
			if (!depth)
				root_seen = 1;
			if (++depth == 2) {
				in_chosen = name_is(p, "chosen");
				in_cpus = name_is(p, "cpus");
			}
			p += ((unsigned long)(nul - p) + 4) & ~3UL;
		} else if (token == 2) { /* FDT_END_NODE */
			if (!depth)
				return -1;
			depth--;
		} else if (token == 3) { /* FDT_PROP */
			if (!depth || end - p < 8)
				return -1;
			unsigned long len = be32(p), offset = be32(p + 4);
			p += 8;
			unsigned long padded = (len + 3) & ~3UL;
			if (padded > (unsigned long)(end - p) || offset >= names_size ||
			    terminator(names + offset, names + names_size) == names + names_size)
				return -1;
			if (depth == 2 && in_chosen && name_is(names + offset, "rng-seed")) {
				if (seed || len < sizeof(boot_seed))
					return -1;
				seed = p;
			}
			if (depth == 2 && in_cpus && name_is(names + offset, "timebase-frequency")) {
				if (frequency || len != 4 || !be32(p))
					return -1;
				frequency = be32(p);
			}
			p += padded;
		} else if (token == 9) { /* FDT_END */
			if (depth || !root_seen || p != end || !seed || !frequency)
				return -1;
			timebase = frequency;
			for (unsigned long i = 0; i < sizeof(boot_seed); i++)
				boot_seed[i] = seed[i];
			seed_used = 0;
			return 0;
		} else if (token != 4) { /* FDT_NOP */
			return -1;
		}
	}
	return -1;
}

int rv_boot_random(void *dest, unsigned long len)
{
	if ((!dest && len) || len > sizeof(boot_seed) - seed_used)
		return -1;
	unsigned char *out = dest;
	for (unsigned long i = 0; i < len; i++) {
		out[i] = boot_seed[seed_used];
		boot_seed[seed_used++] = 0;
	}
	return 0;
}

unsigned long long rv_now_ns(void)
{
	unsigned long long ticks;
	__asm__ volatile("rdtime %0" : "=r"(ticks));
	return (ticks / timebase) * 1000000000ULL + (ticks % timebase) * 1000000000ULL / timebase;
}

void rv_slot_putchar(int ch)
{
	rv_arch_putc((unsigned char)ch);
}

static void slot_console(const char *buf, okslot_size len)
{
	for (okslot_size i = 0; i < len; i++)
		rv_slot_putchar(buf[i]);
}

void rv_slot_poweroff(int code)
{
	rv_arch_shutdown(code ? 1 : 0);
}

int rv_slot_start(unsigned long hart, const void *dtb)
{
	if (hart != 0 || timebase || read_boot_fdt(dtb))
		return -1;
	struct okslot_platform platform = {
		.write = slot_console, .now_ns = rv_now_ns, .halt = rv_slot_poweroff,
		.memory_base = arena, .memory_size = sizeof(arena),
		.boot_stack_base = rv_kernel_stack_bottom,
		.boot_stack_size = (unsigned long)rv_kernel_stack_top - (unsigned long)rv_kernel_stack_bottom,
	};
	if (okslot_init(&platform))
		return -1;
	return okslot_boot("mem=48M loglevel=5");
}
