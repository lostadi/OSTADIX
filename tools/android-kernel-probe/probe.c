/* SPDX-License-Identifier: GPL-2.0-only
 * Root-only, transient process-exit BPF capability test. No pinned objects,
 * policy changes, external bytecode, or dependency on an app-owned runtime.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <linux/bpf.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>

#define I(c,d,s,o,v) ((struct bpf_insn){.code=(c),.dst_reg=(d),.src_reg=(s),.off=(o),.imm=(v)})
#define MAP(r,fd) I(BPF_LD|BPF_DW|BPF_IMM,r,BPF_PSEUDO_MAP_FD,0,fd), I(0,0,0,0,0)
#define MOV(r,v) I(BPF_ALU64|BPF_MOV|BPF_K,r,0,0,v)
#define COPY(d,s) I(BPF_ALU64|BPF_MOV|BPF_X,d,s,0,0)
#define CALL(n) I(BPF_JMP|BPF_CALL,0,0,0,n)

static int bpf_call(int command, union bpf_attr *attr) {
    return syscall(__NR_bpf, command, attr, sizeof(*attr));
}

static int make_map(const char *name, unsigned value_size) {
    union bpf_attr a = {0};
    a.map_type = BPF_MAP_TYPE_ARRAY;
    a.key_size = sizeof(uint32_t);
    a.value_size = value_size;
    a.max_entries = 1;
    snprintf(a.map_name, sizeof(a.map_name), "%s", name);
    return bpf_call(BPF_MAP_CREATE, &a);
}

static int map_value(int fd, void *value, int command) {
    uint32_t key = 0;
    union bpf_attr a = {0};
    a.map_fd = fd;
    a.key = (uintptr_t)&key;
    a.value = (uintptr_t)value;
    return bpf_call(command, &a);
}

static int load_program(int selected, int exits) {
    struct bpf_insn p[] = {
        /* 0 */ I(BPF_ST|BPF_W|BPF_MEM,10,0,-4,0),
        /* 1 */ MAP(1,selected),
        /* 3 */ COPY(2,10),
        /* 4 */ I(BPF_ALU64|BPF_ADD|BPF_K,2,0,0,-4),
        /* 5 */ CALL(BPF_FUNC_map_lookup_elem),
        /* 6 */ I(BPF_JMP|BPF_JEQ|BPF_K,0,0,18,0),
        /* 7 */ I(BPF_LDX|BPF_W|BPF_MEM,6,0,0,0),
        /* 8 */ I(BPF_JMP|BPF_JEQ|BPF_K,6,0,16,0),
        /* 9 */ CALL(BPF_FUNC_get_current_pid_tgid),
        /*10 */ COPY(1,0),
        /*11 */ I(BPF_ALU64|BPF_RSH|BPF_K,1,0,0,32),
        /*12 */ I(BPF_JMP|BPF_JNE|BPF_X,1,6,12,0),
        /*13 */ I(BPF_ALU64|BPF_LSH|BPF_K,0,0,0,32),
        /*14 */ I(BPF_ALU64|BPF_RSH|BPF_K,0,0,0,32),
        /*15 */ I(BPF_JMP|BPF_JNE|BPF_X,0,6,9,0),
        /*16 */ MAP(1,exits),
        /*18 */ COPY(2,10),
        /*19 */ I(BPF_ALU64|BPF_ADD|BPF_K,2,0,0,-4),
        /*20 */ CALL(BPF_FUNC_map_lookup_elem),
        /*21 */ I(BPF_JMP|BPF_JEQ|BPF_K,0,0,3,0),
        /*22 */ MOV(1,1),
        /*23 */ I(BPF_STX|BPF_DW|BPF_ATOMIC,0,1,0,BPF_ADD),
        /*24 */ MOV(0,0),
        /*25 */ MOV(0,0),
        /*26 */ I(BPF_JMP|BPF_EXIT,0,0,0,0)
    };
    char log[16384] = {0};
    union bpf_attr a = {0};
    a.prog_type = BPF_PROG_TYPE_RAW_TRACEPOINT;
    a.insn_cnt = sizeof(p) / sizeof(p[0]);
    a.insns = (uintptr_t)p;
    a.license = (uintptr_t)"GPL";
    a.log_buf = (uintptr_t)log;
    a.log_size = sizeof(log);
    a.log_level = 1;
    snprintf(a.prog_name, sizeof(a.prog_name), "ostadix_probe");
    int fd = bpf_call(BPF_PROG_LOAD, &a);
    if (fd < 0) fprintf(stderr, "BPF verifier: %s\n", log);
    return fd;
}

static int wait_child(pid_t *child) {
    int status;
    pid_t got;
    do { got = waitpid(*child, &status, 0); } while (got < 0 && errno == EINTR);
    if (got == *child) {
        /* Ownership ends when reaped, even if the exit status failed the test. */
        *child = -1;
        return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
    }
    if (got < 0 && errno == ECHILD) *child = -1;
    return -1;
}

int main(int argc, char **argv) {
    if (argc != 2 || strcmp(argv[1], "self-test") != 0) {
        fprintf(stderr, "Usage: %s self-test\n", argv[0]);
        return 64;
    }
    if (geteuid() != 0) {
        fprintf(stderr, "Root identity required; no kernel objects created.\n");
        return 77;
    }
    int selected = -1, exits = -1, prog = -1, link = -1;
    int pipefd[2] = {-1,-1}, rc = 1;
    pid_t child = -1;
    uint64_t unselected = 0, matched = 0;
    const char *step = "create selected map";
    struct utsname system;
    if (uname(&system) != 0) { perror("uname"); return 1; }
    selected = make_map("ostadix_sel", sizeof(uint32_t));
    if (selected < 0) goto done;
    step = "create counter map";
    exits = make_map("ostadix_exits", sizeof(uint64_t));
    if (exits < 0) goto done;
    step = "load program";
    prog = load_program(selected, exits);
    if (prog < 0) goto done;
    step = "attach process exit";
    union bpf_attr a = {0};
    a.raw_tracepoint.name = (uintptr_t)"sched_process_exit";
    a.raw_tracepoint.prog_fd = prog;
    link = bpf_call(BPF_RAW_TRACEPOINT_OPEN, &a);
    if (link < 0) goto done;
    step = "unselected child";
    child = fork();
    if (child == 0) _exit(0);
    if (child < 0) goto done;
    if (wait_child(&child) != 0) goto done;
    if (map_value(exits, &unselected, BPF_MAP_LOOKUP_ELEM) < 0 || unselected != 0) goto done;
    step = "selected child";
    if (pipe(pipefd) != 0) goto done;
    child = fork();
    if (child == 0) {
        char c;
        close(pipefd[1]);
        ssize_t n;
        do { n = read(pipefd[0], &c, 1); } while (n < 0 && errno == EINTR);
        _exit(n == 0 ? 0 : 1);
    }
    if (child < 0) goto done;
    close(pipefd[0]); pipefd[0] = -1;
    uint32_t pid = child;
    if (map_value(selected, &pid, BPF_MAP_UPDATE_ELEM) < 0) goto done;
    close(pipefd[1]); pipefd[1] = -1;
    if (wait_child(&child) != 0) goto done;
    if (map_value(exits, &matched, BPF_MAP_LOOKUP_ELEM) < 0 || matched != 1) goto done;
    rc = 0;
done:
    if (rc != 0) fprintf(stderr, "Failed at %s: errno=%d (%s)\n", step, errno, strerror(errno));
    for (int i = 0; i < 2; ++i) if (pipefd[i] >= 0) close(pipefd[i]);
    if (child > 0) { kill(child, SIGKILL); wait_child(&child); }
    /* Last attachment FD close detaches; destruction can finish asynchronously. */
    if (link >= 0 && close(link) != 0) rc = 1;
    if (prog >= 0 && close(prog) != 0) rc = 1;
    if (exits >= 0 && close(exits) != 0) rc = 1;
    if (selected >= 0 && close(selected) != 0) rc = 1;
    printf("{\"passed\":%s,\"kernel\":\"%s\",\"euid\":%u,\"unselected_exits\":%llu,\"selected_exits\":%llu,\"persistent\":false,\"fds_closed\":%s,\"settled_cleanup_verified\":false}\n",
        rc == 0 ? "true" : "false", system.release, (unsigned)geteuid(),
        (unsigned long long)unselected, (unsigned long long)matched, rc == 0 ? "true" : "false");
    return rc;
}
