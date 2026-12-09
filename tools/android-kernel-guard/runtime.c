/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <bpf/bpf.h>
#include <bpf/libbpf.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
#include "runtime.h"
#include "embedded_bpf.h"

struct guard_runtime {
    struct bpf_object *object;
    struct bpf_link *links[GUARD_HOOKS];
    int files[GUARD_MAX_INODES];
    unsigned int count;
    int frozen;
    int targets;
    int counters;
};

struct guard_runtime *guard_new(void)
{
    struct guard_runtime *g = calloc(1, sizeof(*g));
    if (!g) return NULL;
    g->targets = g->counters = -1;
    g->object = bpf_object__open_mem(embedded_bpf, sizeof(embedded_bpf), NULL);
    if (!g->object || libbpf_get_error(g->object)) {
        g->object = NULL;
        goto fail;
    }
    if (bpf_object__load(g->object) != 0) goto fail;
    g->targets = bpf_object__find_map_fd_by_name(g->object, "guarded");
    g->counters = bpf_object__find_map_fd_by_name(g->object, "denied");
    if (g->targets < 0 || g->counters < 0) goto fail;
    return g;
fail:
    guard_destroy(g);
    return NULL;
}

int guard_add_fd(struct guard_runtime *g, int fd)
{
    struct stat st;
    if (!g || g->frozen || g->count >= GUARD_MAX_INODES) { errno = EINVAL; return -1; }
    int pinned = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (pinned < 0) return -1;
    if (fstat(pinned, &st) != 0) goto fail;
    if ((!S_ISREG(st.st_mode) && !S_ISDIR(st.st_mode)) ||
            major(st.st_dev) >= (1U << 12) || minor(st.st_dev) >= (1U << 20)) {
        errno = EINVAL; goto fail;
    }
    struct guard_key key = { .ino = st.st_ino,
        .dev = ((unsigned int)major(st.st_dev) << 20) | (unsigned int)minor(st.st_dev) };
    unsigned int value = 1;
    if (bpf_map_update_elem(g->targets, &key, &value, BPF_NOEXIST) != 0) goto fail;
    g->files[g->count++] = pinned;
    return 0;
fail:
    close(pinned);
    return -1;
}

int guard_attach(struct guard_runtime *g)
{
    static const char *names[GUARD_HOOKS] = {"ostadix_inode", "ostadix_file", "ostadix_mmap"};
    if (!g || g->frozen || !g->count) { errno = EINVAL; return -1; }
    if (bpf_map_freeze(g->targets) != 0) return -1;
    g->frozen = 1;
    for (unsigned int i = 0; i < GUARD_HOOKS; i++) {
        struct bpf_program *program = bpf_object__find_program_by_name(g->object, names[i]);
        if (!program) goto fail;
        g->links[i] = bpf_program__attach_lsm(program);
        if (!g->links[i] || libbpf_get_error(g->links[i])) {
            g->links[i] = NULL;
            goto fail;
        }
    }
    return 0;
fail:
    for (unsigned int i = 0; i < GUARD_HOOKS; i++) {
        bpf_link__destroy(g->links[i]); g->links[i] = NULL;
    }
    return -1;
}

int guard_counts(struct guard_runtime *g, uint64_t counts[GUARD_HOOKS])
{
    if (!g) { errno = EINVAL; return -1; }
    int cpus = libbpf_num_possible_cpus();
    if (cpus < 1 || cpus > 65536) { errno = EINVAL; return -1; }
    uint64_t *values = calloc((size_t)cpus, sizeof(*values));
    if (!values) return -1;
    int rc = 0;
    for (unsigned int i = 0; i < GUARD_HOOKS; i++) {
        counts[i] = 0;
        if (bpf_map_lookup_elem(g->counters, &i, values) != 0) { rc = -1; break; }
        for (int cpu = 0; cpu < cpus; cpu++) counts[i] += values[cpu];
    }
    free(values);
    return rc;
}

int guard_map_fd(struct guard_runtime *g) { return g ? g->targets : -1; }

void guard_destroy(struct guard_runtime *g)
{
    if (!g) return;
    /* Remove hooks before releasing the inode lifetime references. */
    for (unsigned int i = 0; i < GUARD_HOOKS; i++) bpf_link__destroy(g->links[i]);
    bpf_object__close(g->object);
    for (unsigned int i = 0; i < g->count; i++) close(g->files[i]);
    free(g);
}
