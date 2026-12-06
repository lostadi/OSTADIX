/*
 * OKernel Linux slot: the 40 Linux Kernel Library host operations,
 * implemented freestanding on top of struct okslot_platform.
 *
 * Execution model: cooperative green threads on one CPU with interrupts
 * left alone. LKL serialises all Linux execution behind its own CPU lock,
 * so at most one Linux thread runs at a time; a thread gives up the CPU
 * only by blocking on a semaphore, mutex or join, or by exiting. Timers are
 * delivered by the scheduler: when nothing is runnable it waits on the
 * platform clock for the earliest armed timer and runs the timer function
 * in a fresh thread, as LKL's POSIX host does with SIGEV_THREAD.
 *
 * Built freestanding with integer registers only; uses no libc.
 */
#include <stdarg.h>
#include "okslot.h"

/* ---- LKL ABI, pinned to arch/lkl/include/uapi/asm/host_ops.h ---------- */

typedef unsigned long lkl_thread_t;
struct lkl_jmp_buf { unsigned long buf[128]; };
struct lkl_sem;
struct lkl_mutex;
struct lkl_tls_key;

struct lkl_host_operations {
	const char *virtio_devices;
	void (*print)(const char *str, int len);
	void (*panic)(void);
	struct lkl_sem *(*sem_alloc)(int count);
	void (*sem_free)(struct lkl_sem *sem);
	void (*sem_up)(struct lkl_sem *sem);
	void (*sem_down)(struct lkl_sem *sem);
	struct lkl_mutex *(*mutex_alloc)(int recursive);
	void (*mutex_free)(struct lkl_mutex *mutex);
	void (*mutex_lock)(struct lkl_mutex *mutex);
	void (*mutex_unlock)(struct lkl_mutex *mutex);
	lkl_thread_t (*thread_create)(void (*f)(void *), void *arg);
	void (*thread_detach)(void);
	void (*thread_exit)(void);
	int (*thread_join)(lkl_thread_t tid);
	lkl_thread_t (*thread_self)(void);
	int (*thread_equal)(lkl_thread_t a, lkl_thread_t b);
	void *(*thread_stack)(unsigned long *size);
	struct lkl_tls_key *(*tls_alloc)(void (*destructor)(void *));
	void (*tls_free)(struct lkl_tls_key *key);
	int (*tls_set)(struct lkl_tls_key *key, void *data);
	void *(*tls_get)(struct lkl_tls_key *key);
	void *(*mem_alloc)(unsigned long);
	void (*mem_free)(void *);
	void *(*page_alloc)(unsigned long size);
	void (*page_free)(void *addr, unsigned long size);
	unsigned long long (*time)(void);
	void *(*timer_alloc)(void (*fn)(void));
	int (*timer_set_oneshot)(void *timer, unsigned long delta);
	void (*timer_free)(void *timer);
	void *(*ioremap)(long addr, int size);
	int (*iomem_access)(const volatile void *addr, void *val, int size, int write);
	void (*jmp_buf_set)(struct lkl_jmp_buf *jmpb, void (*f)(void));
	void (*jmp_buf_longjmp)(struct lkl_jmp_buf *jmpb, int val);
	void *(*memcpy)(void *dest, const void *src, unsigned long count);
	void *(*memset)(void *s, int c, unsigned long count);
	void *(*memmove)(void *dest, const void *src, unsigned long count);
	void *(*mmap)(void *addr, unsigned long size, int prot);
	int (*munmap)(void *addr, unsigned long size);
	void (*shmem_init)(unsigned long size);
	void *(*shmem_mmap)(void *addr, unsigned long pg_off, unsigned long size, int prot);
	void *pci_ops;
};

extern int lkl_init(struct lkl_host_operations *ops);
extern int lkl_start_kernel(const char *fmt, ...);
extern long lkl_syscall(long no, long *params);
extern long lkl_sys_halt(void);

/* The slot's operation table; LKL helpers outside the kernel object
 * (lkl_printf, lkl_bug) refer to it by this name. */
struct lkl_host_operations lkl_host_ops;

static struct okslot_platform plat;

/* ---- freestanding memory primitives --------------------------------- */

void *memcpy(void *dest, const void *src, unsigned long n)
{
	unsigned char *d = dest;
	const unsigned char *s = src;
	while (n--)
		*d++ = *s++;
	return dest;
}

void *memset(void *s, int c, unsigned long n)
{
	unsigned char *p = s;
	while (n--)
		*p++ = (unsigned char)c;
	return s;
}

void *memmove(void *dest, const void *src, unsigned long n)
{
	unsigned char *d = dest;
	const unsigned char *s = src;
	if (d == s || n == 0)
		return dest;
	if (d < s) {
		while (n--)
			*d++ = *s++;
	} else {
		d += n;
		s += n;
		while (n--)
			*--d = *--s;
	}
	return dest;
}

static unsigned long slot_strlen(const char *s)
{
	unsigned long n = 0;
	while (s[n])
		n++;
	return n;
}

/* ---- console and formatted output ----------------------------------- */

static void out(const char *s, unsigned long n)
{
	if (plat.write && n)
		plat.write(s, n);
}

struct fmt_buf {
	char *buf;
	unsigned long cap;
	unsigned long len;
};

static void fb_put(struct fmt_buf *fb, char c)
{
	if (fb->len + 1 < fb->cap)
		fb->buf[fb->len] = c;
	fb->len++;
}

static void fb_num(struct fmt_buf *fb, unsigned long long v, int base, int neg,
		   int width, char pad, int upper)
{
	char tmp[24];
	int i = 0;
	const char *digits = upper ? "0123456789ABCDEF" : "0123456789abcdef";
	do {
		tmp[i++] = digits[v % (unsigned)base];
		v /= (unsigned)base;
	} while (v);
	if (neg)
		tmp[i++] = '-';
	while (i < width--)
		fb_put(fb, pad);
	while (i)
		fb_put(fb, tmp[--i]);
}

static int slot_vsnprintf(char *buf, unsigned long cap, const char *fmt, va_list ap)
{
	struct fmt_buf fb = { buf, cap, 0 };
	for (; *fmt; fmt++) {
		if (*fmt != '%') {
			fb_put(&fb, *fmt);
			continue;
		}
		fmt++;
		char pad = ' ';
		int width = 0, lng = 0;
		if (*fmt == '-')
			fmt++;
		if (*fmt == '0') {
			pad = '0';
			fmt++;
		}
		while (*fmt >= '0' && *fmt <= '9')
			width = width * 10 + (*fmt++ - '0');
		while (*fmt == 'l' || *fmt == 'z' || *fmt == 'h') {
			if (*fmt != 'h')
				lng++;
			fmt++;
		}
		switch (*fmt) {
		case 'd':
		case 'i': {
			long long v = lng ? va_arg(ap, long) : va_arg(ap, int);
			fb_num(&fb, v < 0 ? -(unsigned long long)v : (unsigned long long)v,
			       10, v < 0, width, pad, 0);
			break;
		}
		case 'u':
		case 'x':
		case 'X': {
			unsigned long long v = lng ? va_arg(ap, unsigned long) : va_arg(ap, unsigned int);
			fb_num(&fb, v, *fmt == 'u' ? 10 : 16, 0, width, pad, *fmt == 'X');
			break;
		}
		case 'p':
			fb_put(&fb, '0');
			fb_put(&fb, 'x');
			fb_num(&fb, (unsigned long)va_arg(ap, void *), 16, 0, 0, ' ', 0);
			break;
		case 'c':
			fb_put(&fb, (char)va_arg(ap, int));
			break;
		case 's': {
			const char *s = va_arg(ap, const char *);
			if (!s)
				s = "(null)";
			while (*s)
				fb_put(&fb, *s++);
			break;
		}
		case '%':
			fb_put(&fb, '%');
			break;
		case 0:
			fmt--;
			break;
		default:
			fb_put(&fb, '%');
			fb_put(&fb, *fmt);
		}
	}
	if (cap)
		buf[fb.len < cap ? fb.len : cap - 1] = 0;
	return (int)fb.len;
}

static int slot_vprintf(const char *fmt, va_list ap)
{
	char buf[512];
	int n = slot_vsnprintf(buf, sizeof(buf), fmt, ap);
	out(buf, n < (int)sizeof(buf) ? (unsigned long)n : sizeof(buf) - 1);
	return n;
}

int okslot_printf(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int n = slot_vprintf(fmt, ap);
	va_end(ap);
	return n;
}

/* Referenced by the LKL kernel object. */
int lkl_printf(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	int n = slot_vprintf(fmt, ap);
	va_end(ap);
	return n;
}

static void op_panic(void);

void lkl_bug(const char *fmt, ...)
{
	va_list ap;
	va_start(ap, fmt);
	slot_vprintf(fmt, ap);
	va_end(ap);
	op_panic();
}

static void op_print(const char *str, int len)
{
	if (len > 0)
		out(str, (unsigned long)len);
}

static void op_panic(void)
{
	okslot_printf("okslot: Linux instance panicked\n");
	if (plat.halt)
		plat.halt(70);
	for (;;)
		;
}

static void slot_fail(const char *why)
{
	okslot_printf("okslot: fatal: %s\n", why);
	op_panic();
}

/* ---- allocator: first-fit, address-ordered, coalescing --------------- */

struct block {
	unsigned long size; /* bytes including this header */
	unsigned long free;
	struct block *next; /* address order */
	unsigned long magic;
};

#define BLOCK_MAGIC 0x6f6b736c6f74626cUL
#define ALIGN_UP(x, a) (((x) + ((a) - 1)) & ~((unsigned long)(a) - 1))

static struct block *heap;
static unsigned long heap_in_use, heap_peak;

static void heap_init(void *base, unsigned long size)
{
	unsigned long start = ALIGN_UP((unsigned long)base, 64);
	size -= start - (unsigned long)base;
	heap = (struct block *)start;
	heap->size = size & ~63UL;
	heap->free = 1;
	heap->next = 0;
	heap->magic = BLOCK_MAGIC;
}

static void *op_mem_alloc(unsigned long n)
{
	if (n > (1UL << 40))
		return 0;
	unsigned long need = ALIGN_UP(n, 64) + sizeof(struct block);
	need = ALIGN_UP(need, 64);
	for (struct block *b = heap; b; b = b->next) {
		if (!b->free || b->size < need)
			continue;
		if (b->size >= need + 128) {
			struct block *rest = (struct block *)((char *)b + need);
			rest->size = b->size - need;
			rest->free = 1;
			rest->next = b->next;
			rest->magic = BLOCK_MAGIC;
			b->size = need;
			b->next = rest;
		}
		b->free = 0;
		heap_in_use += b->size;
		if (heap_in_use > heap_peak)
			heap_peak = heap_in_use;
		return b + 1;
	}
	return 0;
}

static void op_mem_free(void *p)
{
	if (!p)
		return;
	struct block *b = (struct block *)p - 1;
	if (b->magic != BLOCK_MAGIC || b->free)
		slot_fail("bad free");
	b->free = 1;
	heap_in_use -= b->size;
	for (struct block *c = heap; c; c = c->next) {
		while (c->free && c->next && c->next->free &&
		       (char *)c + c->size == (char *)c->next) {
			c->size += c->next->size;
			c->next = c->next->next;
		}
	}
}

static void *op_page_alloc(unsigned long size)
{
	char *raw = op_mem_alloc(size + 4096 + 16);
	if (!raw)
		return 0;
	char *aligned = (char *)ALIGN_UP((unsigned long)raw + 16, 4096);
	((void **)aligned)[-1] = raw;
	return aligned;
}

static void op_page_free(void *addr, unsigned long size)
{
	(void)size;
	if (addr)
		op_mem_free(((void **)addr)[-1]);
}

/* ---- threads -------------------------------------------------------- */

#define TLS_KEYS 64
#define THREAD_STACK_SIZE (256UL * 1024)
#define STACK_CANARY 0x5354414b43414e59UL

enum { T_RUNNABLE, T_BLOCKED, T_DEAD };

struct thread {
	unsigned long rsp;
	void *stack;
	unsigned long stack_size;
	int state;
	int detached;
	int joined;
	void (*fn)(void *);
	void *arg;
	void *tls[TLS_KEYS];
	struct thread *joiner;
	struct thread *qnext; /* run queue or one wait queue */
	struct thread *anext; /* all threads */
};

struct waitq {
	struct thread *head, *tail;
};

extern void okslot_switch(unsigned long *save_rsp, unsigned long next_rsp);
extern void okslot_thread_entry(void);
extern int okslot_setjmp(unsigned long *buf) __attribute__((returns_twice));
extern void okslot_longjmp(unsigned long *buf, int val) __attribute__((noreturn));

static struct thread boot_thread;
static struct thread *current = &boot_thread;
static struct waitq runq;
static struct thread *all_threads = &boot_thread;
static unsigned long threads_created, context_switches;

static void wq_push(struct waitq *q, struct thread *t)
{
	t->qnext = 0;
	if (q->tail)
		q->tail->qnext = t;
	else
		q->head = t;
	q->tail = t;
}

static struct thread *wq_pop(struct waitq *q)
{
	struct thread *t = q->head;
	if (t) {
		q->head = t->qnext;
		if (!q->head)
			q->tail = 0;
		t->qnext = 0;
	}
	return t;
}

static void make_runnable(struct thread *t)
{
	t->state = T_RUNNABLE;
	wq_push(&runq, t);
}

/* Timers live here because the scheduler delivers them. */
struct timer {
	void (*fn)(void);
	unsigned long long deadline;
	int armed;
	struct timer *next;
};
static struct timer *timers;
static unsigned long timers_fired;

static lkl_thread_t op_thread_create(void (*f)(void *), void *arg);

static void timer_trampoline(void *arg)
{
	((void (*)(void))arg)();
}

static void fire_due_timers(void)
{
	unsigned long long now = plat.now_ns();
	for (struct timer *t = timers; t; t = t->next) {
		if (t->armed && t->deadline <= now) {
			t->armed = 0;
			timers_fired++;
			lkl_thread_t h = op_thread_create(timer_trampoline, (void *)t->fn);
			if (!h)
				slot_fail("no memory for timer thread");
			((struct thread *)h)->detached = 1;
		}
	}
}

static void reap(void)
{
	struct thread **pp = &all_threads;
	while (*pp) {
		struct thread *t = *pp;
		if (t != current && t->state == T_DEAD && (t->detached || t->joined)) {
			*pp = t->anext;
			op_mem_free(t->stack);
			op_mem_free(t);
			continue;
		}
		pp = &t->anext;
	}
}

/* Give the CPU to the next runnable thread. The caller has already set its
 * own state (blocked, dead, or runnable and queued). */
static void schedule(void)
{
	struct thread *next;
	for (;;) {
		fire_due_timers();
		next = wq_pop(&runq);
		if (next)
			break;
		if (current->state == T_RUNNABLE)
			return;
		/* Idle: wait for the earliest armed timer. */
		unsigned long long earliest = ~0ULL;
		for (struct timer *t = timers; t; t = t->next)
			if (t->armed && t->deadline < earliest)
				earliest = t->deadline;
		if (earliest == ~0ULL)
			slot_fail("deadlock: no runnable thread and no armed timer");
		while (plat.now_ns() < earliest) {
#ifdef __riscv
			__asm__ volatile("nop");
#else
			__asm__ volatile("pause");
#endif
		}
	}
	if (next == current)
		return;
	struct thread *prev = current;
	if (prev != &boot_thread && *(unsigned long *)prev->stack != STACK_CANARY)
		slot_fail("slot thread stack overflow");
	if (prev->state == T_RUNNABLE)
		wq_push(&runq, prev);
	current = next;
	context_switches++;
	okslot_switch(&prev->rsp, next->rsp);
	reap();
}

static void block_on(struct waitq *q)
{
	current->state = T_BLOCKED;
	wq_push(q, current);
	schedule();
}

static void op_thread_exit(void);

void okslot_thread_main(struct thread *t)
{
	reap();
	t->fn(t->arg);
	op_thread_exit();
}

static lkl_thread_t op_thread_create(void (*f)(void *), void *arg)
{
	struct thread *t = op_mem_alloc(sizeof(*t));
	if (!t)
		return 0;
	memset(t, 0, sizeof(*t));
	t->stack = op_mem_alloc(THREAD_STACK_SIZE);
	if (!t->stack) {
		op_mem_free(t);
		return 0;
	}
	t->stack_size = THREAD_STACK_SIZE;
	*(unsigned long *)t->stack = STACK_CANARY;
	t->fn = f;
	t->arg = arg;
	unsigned long *sp = (unsigned long *)ALIGN_UP((unsigned long)t->stack + THREAD_STACK_SIZE - 64, 16);
#ifdef __riscv
	/* RV64 LP64 switch frame: s0..s11, ra and one alignment word. */
	sp -= 14;
	memset(sp, 0, 14 * sizeof(*sp));
	sp[0] = (unsigned long)t;
	sp[12] = (unsigned long)okslot_thread_entry;
#else
	/* SysV x86-64 switch frame: r15 r14 r13 r12 rbx rbp ret. */
	*--sp = 0; /* alignment pad so entry sees a 16-byte-aligned rsp+8 */
	*--sp = (unsigned long)okslot_thread_entry;
	*--sp = 0;                  /* rbp */
	*--sp = (unsigned long)t;   /* rbx -> thread */
	*--sp = 0;                  /* r12 */
	*--sp = 0;                  /* r13 */
	*--sp = 0;                  /* r14 */
	*--sp = 0;                  /* r15 */
#endif
	t->rsp = (unsigned long)sp;
	t->anext = all_threads;
	all_threads = t;
	threads_created++;
	make_runnable(t);
	return (lkl_thread_t)t;
}

static void (*tls_destructors[TLS_KEYS])(void *);
static int tls_used[TLS_KEYS];

static void op_thread_exit(void)
{
	struct thread *t = current;
	for (int round = 0; round < 4; round++) {
		int again = 0;
		for (int k = 0; k < TLS_KEYS; k++) {
			void *v = t->tls[k];
			if (v && tls_used[k] && tls_destructors[k]) {
				t->tls[k] = 0;
				tls_destructors[k](v);
				again = 1;
			}
		}
		if (!again)
			break;
	}
	t->state = T_DEAD;
	if (t->joiner)
		make_runnable(t->joiner);
	schedule();
	slot_fail("dead thread resumed");
}

static void op_thread_detach(void)
{
	current->detached = 1;
}

static int op_thread_join(lkl_thread_t tid)
{
	struct thread *t = (struct thread *)tid;
	if (!t || t == current || t->detached)
		return -1;
	while (t->state != T_DEAD) {
		t->joiner = current;
		current->state = T_BLOCKED;
		schedule();
	}
	t->joined = 1;
	reap();
	return 0;
}

static lkl_thread_t op_thread_self(void)
{
	return (lkl_thread_t)current;
}

static int op_thread_equal(lkl_thread_t a, lkl_thread_t b)
{
	return a == b;
}

static void *op_thread_stack(unsigned long *size)
{
	if (current == &boot_thread) {
		if (size)
			*size = plat.boot_stack_size;
		return plat.boot_stack_base;
	}
	if (size)
		*size = current->stack_size;
	return current->stack;
}

/* ---- semaphores and mutexes ----------------------------------------- */

struct lkl_sem {
	long count;
	struct waitq waiters;
};

static struct lkl_sem *op_sem_alloc(int count)
{
	struct lkl_sem *s = op_mem_alloc(sizeof(*s));
	if (s) {
		s->count = count;
		s->waiters.head = s->waiters.tail = 0;
	}
	return s;
}

static void op_sem_free(struct lkl_sem *s)
{
	op_mem_free(s);
}

static void op_sem_up(struct lkl_sem *s)
{
	s->count++;
	struct thread *t = wq_pop(&s->waiters);
	if (t)
		make_runnable(t);
}

static void op_sem_down(struct lkl_sem *s)
{
	while (s->count <= 0)
		block_on(&s->waiters);
	s->count--;
}

struct lkl_mutex {
	int recursive;
	unsigned long depth;
	struct thread *owner;
	struct waitq waiters;
};

static struct lkl_mutex *op_mutex_alloc(int recursive)
{
	struct lkl_mutex *m = op_mem_alloc(sizeof(*m));
	if (m) {
		memset(m, 0, sizeof(*m));
		m->recursive = recursive;
	}
	return m;
}

static void op_mutex_free(struct lkl_mutex *m)
{
	op_mem_free(m);
}

static void op_mutex_lock(struct lkl_mutex *m)
{
	if (m->owner == current && m->recursive) {
		m->depth++;
		return;
	}
	while (m->owner)
		block_on(&m->waiters);
	m->owner = current;
	m->depth = 1;
}

static void op_mutex_unlock(struct lkl_mutex *m)
{
	if (m->owner != current)
		slot_fail("mutex unlocked by non-owner");
	if (--m->depth)
		return;
	m->owner = 0;
	struct thread *t = wq_pop(&m->waiters);
	if (t)
		make_runnable(t);
}

/* ---- thread-local storage ------------------------------------------- */

struct lkl_tls_key {
	int index;
};

static struct lkl_tls_key *op_tls_alloc(void (*destructor)(void *))
{
	for (int k = 0; k < TLS_KEYS; k++) {
		if (!tls_used[k]) {
			struct lkl_tls_key *key = op_mem_alloc(sizeof(*key));
			if (!key)
				return 0;
			key->index = k;
			tls_used[k] = 1;
			tls_destructors[k] = destructor;
			for (struct thread *t = all_threads; t; t = t->anext)
				t->tls[k] = 0;
			return key;
		}
	}
	return 0;
}

static void op_tls_free(struct lkl_tls_key *key)
{
	tls_used[key->index] = 0;
	tls_destructors[key->index] = 0;
	op_mem_free(key);
}

static int op_tls_set(struct lkl_tls_key *key, void *data)
{
	current->tls[key->index] = data;
	return 0;
}

static void *op_tls_get(struct lkl_tls_key *key)
{
	return current->tls[key->index];
}

/* ---- time and timers ------------------------------------------------ */

static unsigned long long op_time(void)
{
	return plat.now_ns();
}

static void *op_timer_alloc(void (*fn)(void))
{
	struct timer *t = op_mem_alloc(sizeof(*t));
	if (!t)
		return 0;
	t->fn = fn;
	t->armed = 0;
	t->next = timers;
	timers = t;
	return t;
}

static int op_timer_set_oneshot(void *timer, unsigned long delta)
{
	struct timer *t = timer;
	t->deadline = plat.now_ns() + delta;
	t->armed = 1;
	return 0;
}

static void op_timer_free(void *timer)
{
	struct timer **pp = &timers;
	while (*pp && *pp != timer)
		pp = &(*pp)->next;
	if (*pp)
		*pp = ((struct timer *)timer)->next;
	op_mem_free(timer);
}

/* ---- device memory (no devices are slotted yet) ---------------------- */

static void *op_ioremap(long addr, int size)
{
	(void)addr;
	(void)size;
	return 0;
}

static int op_iomem_access(const volatile void *addr, void *val, int size, int write)
{
	(void)addr;
	(void)val;
	(void)size;
	(void)write;
	return -1;
}

/* ---- non-local jumps ------------------------------------------------ */

/* Must keep its own frame alive while f runs: a later longjmp returns into
 * it. noinline plus the barrier after f() rule out a tail call. */
static __attribute__((noinline)) void op_jmp_buf_set(struct lkl_jmp_buf *jmpb, void (*f)(void))
{
	if (!okslot_setjmp(jmpb->buf)) {
		f();
		__asm__ volatile("" ::: "memory");
	}
}

static void op_jmp_buf_longjmp(struct lkl_jmp_buf *jmpb, int val)
{
	okslot_longjmp(jmpb->buf, val);
}

/* ---- public entry points -------------------------------------------- */

int okslot_init(const struct okslot_platform *platform)
{
	plat = *platform;
	if (!plat.write || !plat.now_ns || !plat.memory_base || plat.memory_size < (1UL << 20))
		return -1;
	heap_init(plat.memory_base, plat.memory_size);
	boot_thread.state = T_RUNNABLE;

	lkl_host_ops = (struct lkl_host_operations){
		.print = op_print,
		.panic = op_panic,
		.sem_alloc = op_sem_alloc,
		.sem_free = op_sem_free,
		.sem_up = op_sem_up,
		.sem_down = op_sem_down,
		.mutex_alloc = op_mutex_alloc,
		.mutex_free = op_mutex_free,
		.mutex_lock = op_mutex_lock,
		.mutex_unlock = op_mutex_unlock,
		.thread_create = op_thread_create,
		.thread_detach = op_thread_detach,
		.thread_exit = op_thread_exit,
		.thread_join = op_thread_join,
		.thread_self = op_thread_self,
		.thread_equal = op_thread_equal,
		.thread_stack = op_thread_stack,
		.tls_alloc = op_tls_alloc,
		.tls_free = op_tls_free,
		.tls_set = op_tls_set,
		.tls_get = op_tls_get,
		.mem_alloc = op_mem_alloc,
		.mem_free = op_mem_free,
		.page_alloc = op_page_alloc,
		.page_free = op_page_free,
		.time = op_time,
		.timer_alloc = op_timer_alloc,
		.timer_set_oneshot = op_timer_set_oneshot,
		.timer_free = op_timer_free,
		.ioremap = op_ioremap,
		.iomem_access = op_iomem_access,
		.jmp_buf_set = op_jmp_buf_set,
		.jmp_buf_longjmp = op_jmp_buf_longjmp,
		.memcpy = memcpy,
		.memset = memset,
		.memmove = memmove,
	};
	return lkl_init(&lkl_host_ops);
}

/* Number of non-null entries in the 40-slot operation table. mmap, munmap,
 * shmem_init and shmem_mmap stay null: they are used only by CONFIG_MMU
 * builds, and the pinned configuration is no-MMU. ioremap and iomem_access
 * are present but refuse every request until device slots exist. */
int okslot_installed_ops(void)
{
	void **slots = (void **)&lkl_host_ops.print;
	int n = 0;
	for (unsigned i = 0; i < 40; i++)
		n += slots[i] != 0;
	return n;
}

unsigned long okslot_heap_in_use(void)
{
	return heap_in_use;
}

int okslot_boot(const char *cmdline)
{
	int ret = lkl_start_kernel("%s", cmdline);
	okslot_printf("okslot: lkl_start_kernel returned %d (threads %lu, switches %lu, "
		      "timers fired %lu, heap peak %lu KiB)\n",
		      ret, threads_created, context_switches, timers_fired, heap_peak >> 10);
	return ret;
}

long okslot_syscall(long number, long *params)
{
	return lkl_syscall(number, params);
}

long okslot_halt(void)
{
	return lkl_sys_halt();
}

unsigned long okslot_cmdline_len(const char *s)
{
	return slot_strlen(s);
}
