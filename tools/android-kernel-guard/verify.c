/* SPDX-License-Identifier: GPL-2.0-only
 * Independent, read-only inventory for the Android Ostadix kernel guard.
 *
 * Build separately from the guard (native Linux/Android kernel ABI):
 *   cc -O2 -Wall -Wextra -Werror -static-pie verify.c -o ostadix-kernel-verify
 *
 * Run as authorized root. This prints only matching public BPF object metadata
 * and SELinux enforcing state; it never loads, attaches, updates, or pins BPF.
 * Exit 0 means enumeration succeeded and SELinux was enforcing at both reads,
 * not that the arrays are empty. Inspect programs, maps, links, and complete.
 * Names are filters, not authenticated ownership: another program can use them.
 * Enumeration is not an atomic snapshot. Stop guard activity first, retain a
 * before inventory, and repeat after deferred kernel reclamation settles.
 * This cannot prove global absence of other or renamed kernel components.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <linux/bpf.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <unistd.h>

/* Independent read-only BPF inventory. No create/load/attach/update/pin calls. */
static unsigned int errors;
static uint32_t programs[1024];
static size_t program_count;

static int bpf_call(enum bpf_cmd command, union bpf_attr *attr)
{
    return (int)syscall(SYS_bpf, command, attr, sizeof(*attr));
}

static int next_id(enum bpf_cmd command, uint32_t current, uint32_t *next)
{
    union bpf_attr attr = {.start_id = current};
    if (bpf_call(command, &attr) == 0) { *next = attr.next_id; return 1; }
    if (errno == ENOENT) return 0;
    errors++;
    fprintf(stderr, "enumeration command %u failed: %s\n", command, strerror(errno));
    return -1;
}

static int object_info(enum bpf_cmd command, uint32_t id, void *info, uint32_t size)
{
    /* prog_id, map_id and link_id share this UAPI union offset. */
    union bpf_attr attr = {.prog_id = id};
    int fd = bpf_call(command, &attr);
    if (fd < 0) {
        if (errno != ENOENT) { errors++; fprintf(stderr, "object %u open failed: %s\n", id, strerror(errno)); }
        return -1;
    }
    memset(&attr, 0, sizeof(attr));
    attr.info.bpf_fd = (uint32_t)fd;
    attr.info.info_len = size;
    attr.info.info = (uint64_t)(uintptr_t)info;
    int rc = bpf_call(BPF_OBJ_GET_INFO_BY_FD, &attr);
    if (rc < 0) { errors++; fprintf(stderr, "object %u info failed: %s\n", id, strerror(errno)); }
    close(fd);
    return rc;
}

static int relevant_program(const char name[BPF_OBJ_NAME_LEN])
{
    return !strncmp(name, "ostadix_inode", BPF_OBJ_NAME_LEN) ||
        !strncmp(name, "ostadix_file", BPF_OBJ_NAME_LEN) ||
        !strncmp(name, "ostadix_mmap", BPF_OBJ_NAME_LEN);
}

static int known_program(uint32_t id)
{
    for (size_t i = 0; i < program_count; i++) if (programs[i] == id) return 1;
    return 0;
}

static void list_programs(void)
{
    uint32_t current = 0, next;
    int first = 1;
    printf("\"programs\":[");
    while (next_id(BPF_PROG_GET_NEXT_ID, current, &next) > 0) {
        if (next <= current) { errors++; break; }
        current = next;
        struct bpf_prog_info info = {0};
        uint32_t maps[64] = {0};
        info.nr_map_ids = 64;
        info.map_ids = (uint64_t)(uintptr_t)maps;
        if (object_info(BPF_PROG_GET_FD_BY_ID, current, &info, sizeof(info)) != 0) continue;
        if (!relevant_program(info.name)) continue;
        if (program_count == sizeof(programs) / sizeof(programs[0]) || info.nr_map_ids > 64) { errors++; break; }
        programs[program_count++] = info.id;
        printf("%s{\"id\":%u,\"name\":\"%.*s\",\"type\":%u,\"load_time_ns\":%llu,\"map_ids\":[",
            first ? "" : ",", info.id, BPF_OBJ_NAME_LEN, info.name, info.type,
            (unsigned long long)info.load_time);
        first = 0;
        for (uint32_t i = 0; i < info.nr_map_ids; i++) printf("%s%u", i ? "," : "", maps[i]);
        printf("]}");
    }
    printf("],");
}

static void list_maps(void)
{
    uint32_t current = 0, next;
    int first = 1;
    printf("\"maps\":[");
    while (next_id(BPF_MAP_GET_NEXT_ID, current, &next) > 0) {
        if (next <= current) { errors++; break; }
        current = next;
        struct bpf_map_info info = {0};
        if (object_info(BPF_MAP_GET_FD_BY_ID, current, &info, sizeof(info)) != 0) continue;
        if (strncmp(info.name, "guarded", BPF_OBJ_NAME_LEN) && strncmp(info.name, "denied", BPF_OBJ_NAME_LEN)) continue;
        printf("%s{\"id\":%u,\"name\":\"%.*s\",\"type\":%u,\"key_size\":%u,\"value_size\":%u,\"max_entries\":%u,\"flags\":%u}",
            first ? "" : ",", info.id, BPF_OBJ_NAME_LEN, info.name, info.type,
            info.key_size, info.value_size, info.max_entries, info.map_flags);
        first = 0;
    }
    printf("],");
}

static void list_links(void)
{
    uint32_t current = 0, next;
    int first = 1;
    printf("\"links\":[");
    while (next_id(BPF_LINK_GET_NEXT_ID, current, &next) > 0) {
        if (next <= current) { errors++; break; }
        current = next;
        struct bpf_link_info info = {0};
        if (object_info(BPF_LINK_GET_FD_BY_ID, current, &info, sizeof(info)) != 0) continue;
        if (!known_program(info.prog_id)) continue;
        printf("%s{\"id\":%u,\"prog_id\":%u,\"type\":%u}",
            first ? "" : ",", info.id, info.prog_id, info.type);
        first = 0;
    }
    printf("],");
}

static int enforcing(void)
{
    int fd = open("/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    if (fd < 0) fd = open("/proc/1/root/sys/fs/selinux/enforce", O_RDONLY | O_CLOEXEC);
    if (fd < 0) { errors++; return -1; }
    char value = 0;
    ssize_t size = read(fd, &value, 1);
    close(fd);
    if (size != 1 || (value != '0' && value != '1')) { errors++; return -1; }
    return value == '1';
}

int main(void)
{
    if (getuid() || geteuid()) { fputs("root required\n", stderr); return 77; }
    int before = enforcing();
    struct utsname u;
    if (uname(&u) != 0) return 1;
    printf("{\"read_only\":true,\"kernel_release\":\"%s\",\"machine\":\"%s\",\"selinux_enforcing_before\":%d,", u.release, u.machine, before);
    list_programs();
    list_maps();
    list_links();
    int after = enforcing();
    printf("\"selinux_enforcing_after\":%d,\"errors\":%u,\"complete\":%s}\n", after, errors, errors ? "false" : "true");
    return errors || before != 1 || after != 1 ? 1 : 0;
}
