/* Freestanding Sv39 address space for the signed static BusyBox fixture.
 * User VAs always translate to a contiguous private physical backing array.
 * S-mode copies use its supervisor identity alias, with SUM kept clear. */
#include "user_image.h"

#include <stdint.h>
#include <stddef.h>

#define PAGE 4096UL
#define PAGES 4096UL
#define USER_TOP (PAGES * PAGE)
#define USER_BASE 0x10000UL
#define STACK_BASE (USER_TOP - RV_USER_STACK_SIZE)
#define HEAP_LIMIT (STACK_BASE - PAGE)
#define RAM_BASE 0x80000000UL
#define RAM_SIZE (256UL * 1024 * 1024)
#define PA_TABLE __attribute__((aligned(PAGE)))
#define VM_READ 1U
#define VM_WRITE 2U
#define VM_EXEC 4U
#define PTE_VALID 0x01U
#define PTE_USER 0x10U
#define PTE_ACCESSED_DIRTY 0xc0U
#define ELF_LOAD 1
#define ELF_DYNAMIC 2
#define ELF_INTERP 3
#define ELF_GNU_STACK 0x6474e551

struct elf_header {
    unsigned char ident[16];
    uint16_t type, machine;
    uint32_t version;
    uint64_t entry, phoff, shoff;
    uint32_t flags;
    uint16_t ehsize, phentsize, phnum, shentsize, shnum, shstrndx;
};
struct program_header {
    uint32_t type, flags;
    uint64_t offset, vaddr, paddr, filesz, memsz, align;
};
_Static_assert(sizeof(struct elf_header) == 64, "ELF64 header");
_Static_assert(sizeof(struct program_header) == 56, "ELF64 program header");

/* Sv39 tables contain physical page numbers (pointer >> 12) in bits 53:10. */
static uint64_t root_table[512] PA_TABLE;
static uint64_t supervisor_table[512] PA_TABLE;
static uint64_t supervisor_leaves[RAM_SIZE / (512 * PAGE)][512] PA_TABLE;
static uint64_t user_table[512] PA_TABLE;
static uint64_t user_leaves[PAGES / 512][512] PA_TABLE;
static unsigned char backing[USER_TOP] PA_TABLE;
static unsigned char max_prot[PAGES];
static unsigned long entry_ip, entry_sp, initial_brk, current_brk;

extern const char __rv_text_start[], __rv_text_end[], __rv_data_start[];
extern int rv_boot_random(void *dest, unsigned long len);
extern void rv_arch_enter_user(unsigned long entry, unsigned long sp, unsigned long satp)
    __attribute__((noreturn));

static unsigned long page_end(unsigned long addr)
{
    return (addr + PAGE - 1) & ~(PAGE - 1);
}

static uint64_t pte(const void *physical, unsigned int flags)
{
    return ((uintptr_t)physical >> 12 << 10) | flags;
}

static void clear(void *dest, size_t count)
{
    unsigned char *d = dest;
    while (count--)
        *d++ = 0;
}

static void copy(void *dest, const void *src, size_t count)
{
    unsigned char *d = dest;
    const unsigned char *s = src;
    while (count--)
        *d++ = *s++;
}

static uint64_t *user_pte(unsigned long addr)
{
    return &user_leaves[addr >> 21][(addr >> 12) & 511];
}

static void protect_page(unsigned long addr, unsigned int prot)
{
    /* RISC-V requires readable writeable pages. Bits V/U/A/D are set for
     * ordinary user leaves. A zero protection is an invalid translation. */
    unsigned int flags = PTE_VALID | PTE_USER | PTE_ACCESSED_DIRTY | (prot << 1);
    *user_pte(addr) = prot ? pte(backing + addr, flags) : 0;
}

static void add_page(unsigned long addr, unsigned int prot)
{
    clear(backing + addr, PAGE);
    max_prot[addr / PAGE] = prot;
    protect_page(addr, prot);
}

static int build_tables(void)
{
    uintptr_t text = (uintptr_t)__rv_text_start;
    uintptr_t ro = (uintptr_t)__rv_text_end;
    uintptr_t data = (uintptr_t)__rv_data_start;
    if ((text | ro | data) & (PAGE - 1) || text < RAM_BASE || text >= ro ||
        ro > data || data >= RAM_BASE + RAM_SIZE)
        return -1;
    clear(root_table, sizeof(root_table));
    clear(user_leaves, sizeof(user_leaves));
    clear(max_prot, sizeof(max_prot));
    root_table[RAM_BASE >> 30] = pte(supervisor_table, PTE_VALID);
    for (unsigned long i = 0; i < RAM_SIZE / PAGE; ++i) {
        uintptr_t va = RAM_BASE + i * PAGE;
        unsigned int prot = va >= text && va < ro ? VM_READ | VM_EXEC :
                            va >= ro && va < data ? VM_READ : VM_READ | VM_WRITE;
        if (!(i % 512))
            supervisor_table[i / 512] = pte(supervisor_leaves[i / 512], PTE_VALID);
        supervisor_leaves[i / 512][i % 512] = pte((void *)va, PTE_VALID | PTE_ACCESSED_DIRTY | (prot << 1));
    }
    root_table[0] = pte(user_table, PTE_VALID);
    for (unsigned int i = 0; i < PAGES / 512; ++i)
        user_table[i] = pte(user_leaves[i], PTE_VALID);
    return 0;
}

static int load_segment(const unsigned char *elf, unsigned long size,
                        const struct program_header *p)
{
    if (p->filesz > p->memsz || p->offset > size || p->filesz > size - p->offset ||
        (p->align > 1 && ((p->align & (p->align - 1)) ||
         ((p->vaddr - p->offset) & (p->align - 1)))))
        return -1;
    if (!p->memsz)
        return 0;
    if (p->vaddr < USER_BASE || p->vaddr >= HEAP_LIMIT || p->memsz > HEAP_LIMIT - p->vaddr)
        return -1;
    unsigned long end = p->vaddr + p->memsz;
    /* Support readable executable or data segments with disjoint pages. */
    if (!(p->flags & 4) || (p->flags & ~7U) || (p->flags & 3) == 3)
        return -1;
    unsigned int prot = VM_READ | (p->flags & 2 ? VM_WRITE : 0) |
                        (p->flags & 1 ? VM_EXEC : 0);
    for (unsigned long va = p->vaddr & ~(PAGE - 1); va < end; va += PAGE) {
        if (max_prot[va / PAGE])
            return -1;
        add_page(va, prot);
    }
    copy(backing + p->vaddr, elf + p->offset, p->filesz);
    if (initial_brk < page_end(end))
        initial_brk = page_end(end);
    return 0;
}

static unsigned long push_bytes(unsigned long *sp, const void *data, size_t size)
{
    *sp -= size;
    copy(backing + *sp, data, size);
    return *sp;
}

static int make_stack(const struct elf_header *h, unsigned long phdr)
{
    for (unsigned long va = STACK_BASE; va < USER_TOP; va += PAGE)
        add_page(va, VM_READ | VM_WRITE);
    unsigned char random[16];
    if (rv_boot_random(random, sizeof(random)) != 0)
        return -1;
    unsigned long sp = USER_TOP;
    unsigned long random_addr = push_bytes(&sp, random, sizeof(random));
    volatile unsigned char *seed = random;
    for (size_t i = 0; i < sizeof(random); ++i)
        seed[i] = 0;
    const unsigned long a2 = push_bytes(&sp, "-sr", 4);
    const unsigned long a1 = push_bytes(&sp, "uname", 6);
    const unsigned long a0 = push_bytes(&sp, "busybox", 8);
    enum { AT_NULL=0, AT_PHDR=3, AT_PHENT=4, AT_PHNUM=5, AT_PAGESZ=6,
           AT_BASE=7, AT_ENTRY=9, AT_UID=11, AT_EUID=12, AT_GID=13, AT_EGID=14,
           AT_CLKTCK=17, AT_SECURE=23, AT_RANDOM=25, AT_EXECFN=31 };
    const unsigned long words[] = {
        3, a0, a1, a2, 0, 0, /* argc, argv, envp */
        AT_PHDR, phdr, AT_PHENT, sizeof(struct program_header), AT_PHNUM, h->phnum,
        AT_PAGESZ, PAGE, AT_BASE, 0, AT_ENTRY, h->entry,
        AT_UID, 0, AT_EUID, 0, AT_GID, 0, AT_EGID, 0, AT_CLKTCK, 100,
        AT_SECURE, 0, AT_RANDOM, random_addr, AT_EXECFN, a0, AT_NULL, 0
    };
    entry_sp = (sp - sizeof(words)) & ~15UL;
    copy(backing + entry_sp, words, sizeof(words));
    return 0;
}

int rv_user_load(const unsigned char *elf, unsigned long size)
{
    struct elf_header h;
    unsigned long phdr = 0;
    int executable_entry = 0;
    entry_ip = 0;
    initial_brk = current_brk = 0;
    if (!elf || size < sizeof(h))
        return -1;
    copy(&h, elf, sizeof(h));
    if (h.ident[0] != 0x7f || h.ident[1] != 'E' || h.ident[2] != 'L' ||
        h.ident[3] != 'F' || h.ident[4] != 2 || h.ident[5] != 1 || h.ident[6] != 1 ||
        h.type != 2 || h.machine != 243 || h.version != 1 || (h.flags & 6) != 4 ||
        h.ehsize != sizeof(h) || h.phentsize != sizeof(struct program_header) ||
        !h.phnum || h.phnum > 128 || h.phoff > size ||
        h.phnum * sizeof(struct program_header) > size - h.phoff || (h.entry & 1) ||
        build_tables() != 0)
        return -1;
    for (unsigned int i = 0; i < h.phnum; ++i) {
        struct program_header p;
        copy(&p, elf + h.phoff + i * sizeof(p), sizeof(p));
        if (p.type == ELF_INTERP || p.type == ELF_DYNAMIC ||
            (p.type == ELF_GNU_STACK && (p.flags & 1)))
            return -1;
        if (p.type != ELF_LOAD)
            continue;
        if (load_segment(elf, size, &p) != 0)
            return -1;
        if ((p.flags & 1) && h.entry >= p.vaddr && h.entry - p.vaddr < p.filesz)
            executable_entry = 1;
        if (h.phoff >= p.offset && h.phoff - p.offset <= p.filesz &&
            h.phnum * sizeof(p) <= p.filesz - (h.phoff - p.offset))
            phdr = p.vaddr + (h.phoff - p.offset);
    }
    if (!executable_entry || !phdr || make_stack(&h, phdr) != 0)
        return -1;
    current_brk = initial_brk;
    entry_ip = h.entry;
    return 0;
}

void *rv_user_span(unsigned long addr, unsigned long len, int writable)
{
    unsigned int required = writable ? VM_WRITE : VM_READ;
    if (!entry_ip || addr < USER_BASE || addr >= USER_TOP || len > USER_TOP - addr)
        return NULL;
    for (unsigned long va = addr & ~(PAGE - 1); va < addr + (len ? len : 1); va += PAGE)
        if (!(*user_pte(va) & (required << 1)))
            return NULL;
    return backing + addr;
}

unsigned long rv_user_brk(unsigned long requested)
{
    if (!entry_ip || requested < initial_brk || requested > HEAP_LIMIT)
        return current_brk;
    unsigned long before = page_end(current_brk), after = page_end(requested);
    for (unsigned long va = before; va < after; va += PAGE)
        add_page(va, VM_READ | VM_WRITE);
    for (unsigned long va = after; va < before; va += PAGE) {
        max_prot[va / PAGE] = 0;
        *user_pte(va) = 0;
    }
    __asm__ volatile ("sfence.vma" ::: "memory");
    return current_brk = requested;
}

long rv_user_mprotect(unsigned long addr, unsigned long len, unsigned long prot)
{
    if ((addr & (PAGE - 1)) || (prot & ~7UL))
        return -22;
    if ((prot & VM_WRITE) && (prot & VM_EXEC))
        return -13;
    if (!entry_ip || addr < USER_BASE || addr >= USER_TOP || len > USER_TOP - addr)
        return -12;
    if (prot & VM_WRITE)
        prot |= VM_READ;
    unsigned long end = page_end(addr + len);
    for (unsigned long va = addr; va < end; va += PAGE) {
        unsigned int cap = max_prot[va / PAGE];
        if (!cap)
            return -12;
        if (prot & ~cap)
            return -13;
    }
    for (unsigned long va = addr; va < end; va += PAGE)
        protect_page(va, prot);
    __asm__ volatile ("sfence.vma" ::: "memory");
    return 0;
}

void rv_user_enter(void)
{
    if (!entry_ip)
        __builtin_trap();
    rv_arch_enter_user(entry_ip, entry_sp, (8UL << 60) | ((uintptr_t)root_table >> 12));
}
