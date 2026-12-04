/*
 * OKernel Linux slot: the freestanding implementation of the Linux Kernel
 * Library's host operations. See docs/OKERNEL_SLOTS.md.
 *
 * The slot needs exactly three things from the platform underneath it
 * (O-core in boot mode 36, or the hosted self-containment harness):
 * a console write, a monotonic nanosecond clock, and one memory region.
 * Everything else (threads, semaphores, mutexes, TLS, timers, allocator,
 * formatted printing) lives inside the slot, so no libc is involved.
 */
#ifndef OKSLOT_H
#define OKSLOT_H

typedef unsigned long okslot_size;

struct okslot_platform {
	void (*write)(const char *buf, okslot_size len);
	unsigned long long (*now_ns)(void);
	void (*halt)(int code);
	void *memory_base;
	okslot_size memory_size;
	/* Bounds of the stack the caller of okslot_boot runs on. */
	void *boot_stack_base;
	okslot_size boot_stack_size;
};

/* Install the platform and the 40 host operations into Linux (lkl_init). */
int okslot_init(const struct okslot_platform *platform);

/* Start the slotted Linux with a kernel command line; returns 0 once
 * Linux's init has completed and it is ready to answer system calls. */
int okslot_boot(const char *cmdline);

/* Forward one Linux system call to the slotted instance. */
long okslot_syscall(long number, long *params);

/* Stop the slotted Linux instance. */
long okslot_halt(void);

int okslot_printf(const char *fmt, ...);

/* Non-null operations installed (36 of 40 with the pinned no-MMU config). */
int okslot_installed_ops(void);

/* Bytes currently allocated from the slot heap. */
unsigned long okslot_heap_in_use(void);

#endif
