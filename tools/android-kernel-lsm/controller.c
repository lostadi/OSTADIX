/* SPDX-License-Identifier: GPL-2.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <sched.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/reboot.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <unistd.h>
#include "ostadix_lsm.h"

static int failures, checks;
static void check(const char *name, int passed)
{
    checks++;
    if (!passed) failures++;
    printf("{\"test\":\"%s\",\"passed\":%s}\n", name, passed ? "true" : "false");
    fflush(stdout);
}

static int initial_root(void)
{
    uid_t r, e, s;
    return getresuid(&r, &e, &s) == 0 && r == 0 && e == 0 && s == 0 && setfsuid(-1) == 0;
}

static void request_init(struct ostadix_lsm_set *request)
{
    memset(request, 0, sizeof(*request));
    request->abi_version = OSTADIX_LSM_ABI_VERSION;
    for (unsigned i = 0; i < OSTADIX_LSM_MAX_INODES; i++) request->fds[i] = -1;
}

static int get_status(int control, struct ostadix_lsm_status *status)
{
    memset(status, 0, sizeof(*status));
    if (ioctl(control, OSTADIX_LSM_STATUS, status)) return -1;
    if (status->abi_version != OSTADIX_LSM_ABI_VERSION ||
        status->count > OSTADIX_LSM_MAX_INODES || status->active > 1) {
        errno = EPROTO; return -1;
    }
    return 0;
}

static int clear_generation(int control, uint64_t generation)
{
    struct ostadix_lsm_clear request = {
        .abi_version = OSTADIX_LSM_ABI_VERSION,
        .expected_generation = generation,
    };
    return ioctl(control, OSTADIX_LSM_CLEAR, &request);
}

static const char *target_names[] = {
    "ostadix-kernel-lsm", "ostadix-kernel-probe", "ostadix-process-identity"
};

struct selected_targets {
    int anchor;
    struct ostadix_lsm_set request;
};

static int safe_node(int fd, int directory)
{
    struct stat st;
    if (fstat(fd, &st)) return 0;
    if (st.st_uid != 0 || st.st_gid != 0 || (st.st_mode & 07777) != 0700 ||
        !(directory ? S_ISDIR(st.st_mode) : (S_ISREG(st.st_mode) && st.st_nlink == 1))) {
        errno = EPERM; return 0;
    }
    return 1;
}

static void close_targets(struct selected_targets *targets)
{
    int saved = errno;
    for (unsigned i = 0; i < OSTADIX_LSM_MAX_INODES; i++) {
        if (targets->request.fds[i] >= 0) close(targets->request.fds[i]);
        targets->request.fds[i] = -1;
    }
    if (targets->anchor >= 0) close(targets->anchor);
    targets->anchor = -1;
    errno = saved;
}

static int collect_targets(const char *anchor, struct selected_targets *targets)
{
    request_init(&targets->request);
    targets->anchor = open(anchor, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (targets->anchor < 0 || !safe_node(targets->anchor, 1)) goto fail;
    targets->request.fds[0] = openat(targets->anchor, "ostadix",
                                   O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (targets->request.fds[0] < 0 || !safe_node(targets->request.fds[0], 1)) goto fail;
    targets->request.fds[1] = openat(targets->request.fds[0], "kernel",
                                   O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (targets->request.fds[1] < 0 || !safe_node(targets->request.fds[1], 1)) goto fail;
    for (unsigned i = 0; i < 3; i++) {
        targets->request.fds[i + 2] = openat(targets->request.fds[1], target_names[i],
                                           O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (targets->request.fds[i + 2] < 0 || !safe_node(targets->request.fds[i + 2], 0)) goto fail;
    }
    targets->request.count = 5;
    return 0;
fail:
    close_targets(targets);
    return -1;
}

/* Snapshot validation. An administrator can still change paths after it returns. */
static int policy_current_at(int control, const char *anchor, struct ostadix_lsm_status *status)
{
    struct selected_targets targets;
    struct ostadix_lsm_status after;
    int current = 0;
    if (get_status(control, status)) return -1;
    if (!status->active || status->count != 5) { errno = ESTALE; return 0; }
    if (collect_targets(anchor, &targets)) return 0;
    for (unsigned i = 0; i < targets.request.count; i++) {
        struct stat st;
        if (!safe_node(targets.request.fds[i], i < 2) || fstat(targets.request.fds[i], &st)) goto done;
        uint64_t device = ((uint64_t)major(st.st_dev) << 20) | minor(st.st_dev);
        if (device > UINT32_MAX || status->inodes[i].dev != device ||
            status->inodes[i].ino != (uint64_t)st.st_ino ||
            status->inodes[i].kind != (i < 2 ? OSTADIX_LSM_DIRECTORY : OSTADIX_LSM_REGULAR)) {
            errno = ESTALE; goto done;
        }
    }
    if (get_status(control, &after)) { current = -1; goto done; }
    if (!after.active || after.count != status->count || after.generation != status->generation ||
        memcmp(after.inodes, status->inodes, sizeof(status->inodes))) {
        *status = after; errno = ESTALE; goto done;
    }
    *status = after;
    current = 1;
done:
    close_targets(&targets);
    return current;
}

static int activate_at(int control, const char *anchor)
{
    struct selected_targets targets;
    struct ostadix_lsm_status before, status;
    if (get_status(control, &before)) return 1;
    if (before.active) { errno = EBUSY; return 1; }
    if (collect_targets(anchor, &targets)) return 1;
    targets.request.expected_generation = before.generation;
    int rc = ioctl(control, OSTADIX_LSM_SET, &targets.request);
    close_targets(&targets);
    if (rc) return 1;
    if (policy_current_at(control, anchor, &status) == 1 && status.generation == before.generation + 1) return 0;
    int saved = errno;
    /* Clear only our generation if installation changed during provisioning. */
    if (clear_generation(control, before.generation + 1))
        perror("activation cleanup generation changed");
    errno = saved;
    return 1;
}

static int wait_child(pid_t pid)
{
    int status;
    if (pid < 0) return 255;
    while (waitpid(pid, &status, 0) < 0) if (errno != EINTR) return 255;
    return WIFEXITED(status) ? WEXITSTATUS(status) : 255;
}

struct credentials { uid_t r, e, s, fs; const char *name; };
static const struct credentials cases[] = {
    {0, 0, 0, 0, "root"}, {1000, 1000, 1000, 1000, "ordinary"},
    {1000, 0, 0, 0, "real"}, {0, 1000, 0, 0, "effective"},
    {0, 0, 1000, 0, "saved"}, {0, 0, 0, 1000, "filesystem"},
};

static int set_credentials(unsigned which)
{
    const struct credentials *c = &cases[which];
    if (setgroups(0, NULL) || setresgid(1000, 1000, 1000) ||
        setresuid(c->r, c->e, c->s)) return -1;
    (void)setfsuid(c->fs);
    uid_t r, e, s;
    return getresuid(&r, &e, &s) || r != c->r || e != c->e || s != c->s ||
           (uid_t)setfsuid(-1) != c->fs ? -1 : 0;
}

enum operation { OPEN, READ, WRITE, MAP, SEARCH, CONTROL, OPEN_CONTROL, DENIED_SET, DENIED_CLEAR };
static const char *opnames[] = {"open", "read", "write", "mmap", "search", "control", "open_control", "set_control", "clear_control"};

static int operation(enum operation op, const char *file, const char *inside, int preopen, int control)
{
    int fd; char byte = 0;
    struct ostadix_lsm_status status;
    void *mapping;
    switch (op) {
    case OPEN: case SEARCH:
        fd = open(op == OPEN ? file : inside, O_RDONLY | O_CLOEXEC);
        if (fd < 0) return -1;
        close(fd); return 0;
    case READ: return pread(preopen, &byte, 1, 0) == 1 ? 0 : -1;
    case WRITE: return pwrite(preopen, "x", 1, 0) == 1 ? 0 : -1;
    case MAP:
        mapping = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, preopen, 0);
        if (mapping == MAP_FAILED) return -1;
        byte = *(volatile char *)mapping;
        (void)byte; munmap(mapping, 4096); return 0;
    case CONTROL: return get_status(control, &status);
    case OPEN_CONTROL:
        fd = open(OSTADIX_LSM_CONTROL, O_RDWR | O_CLOEXEC);
        if (fd < 0) return -1;
        close(fd); return 0;
    case DENIED_SET: return ioctl(control, OSTADIX_LSM_SET, (void *)(uintptr_t)1);
    case DENIED_CLEAR: return ioctl(control, OSTADIX_LSM_CLEAR, (void *)(uintptr_t)1);
    }
    errno = EINVAL; return -1;
}

static void test_matrix(const char *phase, int active, const char *file,
                        const char *inside, int preopen, int control)
{
    for (unsigned c = 0; c < sizeof(cases) / sizeof(cases[0]); c++) {
        for (enum operation op = OPEN; op <= DENIED_CLEAR; op++) {
            if (c == 0 && op >= DENIED_SET) continue;
            int denied = c != 0 && (active || op >= CONTROL);
            pid_t child = fork();
            if (child == 0) {
                if (set_credentials(c)) _exit(120);
                errno = 0;
                int rc = operation(op, file, inside, preopen, control);
                _exit(denied ? (rc == -1 && (errno == EPERM ||
                      (op == OPEN_CONTROL && errno == EACCES)) ? 0 : 121) : (rc == 0 ? 0 : 122));
            }
            char name[96];
            snprintf(name, sizeof(name), "%s_%s_%s", phase, cases[c].name, opnames[op]);
            check(name, wait_child(child) == 0);
        }
    }
}

static int make_file(const char *path, mode_t mode)
{
    int fd = open(path, O_CREAT | O_EXCL | O_RDWR | O_CLOEXEC, mode);
    if (fd < 0) return -1;
    if (fchmod(fd, mode) || ftruncate(fd, 4096) || pwrite(fd, "x", 1, 0) != 1) {
        close(fd); return -1;
    }
    return fd;
}

static int rejected_set(int control, struct ostadix_lsm_set *request, int expected)
{
    errno = 0;
    int result = ioctl(control, OSTADIX_LSM_SET, request);
    struct ostadix_lsm_status status;
    int saved = errno;
    return result == -1 && saved == expected && !get_status(control, &status) && !status.active;
}

static int test_production_status(int control, const char *base)
{
    char anchor[256], ostadix[256], kernel[256], paths[3][256], saved[256], extra[256];
    int files[3] = {-1, -1, -1}, installed = 0, rc = 1;
    unsigned made = 0;
    uint64_t generation = 0;
    struct ostadix_lsm_status before, status;
    snprintf(anchor, sizeof(anchor), "%s/private", base);
    snprintf(ostadix, sizeof(ostadix), "%s/private/ostadix", base);
    snprintf(kernel, sizeof(kernel), "%s/private/ostadix/kernel", base);
    snprintf(saved, sizeof(saved), "%s/private/ostadix/kernel/saved", base);
    snprintf(extra, sizeof(extra), "%s/private/ostadix/kernel/extra", base);
    for (unsigned i = 0; i < 3; i++)
        snprintf(paths[i], sizeof(paths[i]), "%s/private/ostadix/kernel/%s", base, target_names[i]);
    if (mkdir(anchor, 0700)) goto done;
    made = 1;
    if (mkdir(ostadix, 0700)) goto done;
    made = 2;
    if (mkdir(kernel, 0700)) goto done;
    made = 3;
    for (unsigned i = 0; i < 3; i++) {
        files[i] = make_file(paths[i], 0700);
        if (files[i] < 0) goto done;
    }
    check("production_inactive_not_current", policy_current_at(control, anchor, &status) == 0 && !status.active);
    if (get_status(control, &before) || before.active || activate_at(control, anchor)) goto done;
    installed = 1; generation = before.generation + 1;
    check("production_paths_current", policy_current_at(control, anchor, &status) == 1 && status.count == 5);
    if (fchmod(files[0], 0600)) goto done;
    check("production_mode_change_detected", policy_current_at(control, anchor, &status) == 0 && status.active);
    if (fchmod(files[0], 0700) || fchown(files[1], 1000, 0)) goto done;
    check("production_owner_change_detected", policy_current_at(control, anchor, &status) == 0);
    if (fchown(files[1], 0, 0) || fchmod(files[1], 0700) || link(paths[2], extra)) goto done;
    check("production_hardlink_detected", policy_current_at(control, anchor, &status) == 0);
    if (unlink(extra) || chmod(kernel, 0750)) goto done;
    check("production_parent_mode_detected", policy_current_at(control, anchor, &status) == 0);
    if (chmod(kernel, 0700) || rename(paths[0], saved) || symlink("saved", paths[0])) goto done;
    check("production_symlink_detected", policy_current_at(control, anchor, &status) == 0);
    if (unlink(paths[0])) goto done;
    int replacement = make_file(paths[0], 0700);
    if (replacement < 0) goto done;
    close(replacement);
    check("production_replaced_inode_detected", policy_current_at(control, anchor, &status) == 0);
    if (unlink(paths[0]) || rename(saved, paths[0])) goto done;
    check("production_restored_paths_current", policy_current_at(control, anchor, &status) == 1);
    if (clear_generation(control, generation)) goto done;
    installed = 0;
    check("production_clear_not_current", policy_current_at(control, anchor, &status) == 0 && !status.active);
    rc = 0;
done:
    if (rc) { perror("production status fixtures"); check("production_status_completed", 0); }
    if (installed && clear_generation(control, generation)) { perror("production cleanup generation changed"); rc = 1; }
    for (unsigned i = 0; i < 3; i++) {
        if (files[i] >= 0) close(files[i]);
        if (made == 3) unlink(paths[i]);
    }
    if (made == 3) { unlink(saved); unlink(extra); if (rmdir(kernel)) rc = 1; }
    if (made >= 2 && rmdir(ostadix)) rc = 1;
    if (made >= 1 && rmdir(anchor)) rc = 1;
    check("production_fixture_cleanup", rc == 0);
    return rc;
}

static int self_test(void)
{
    int rc = 1, control = -1, filefd = -1, dirfd = -1, innerfd = -1, otherfd = -1;
    int installed = 0;
    uint64_t owned_generation = 0;
    char base[] = "/tmp/ostadix-lsm-XXXXXX";
    char file[256] = "", old[256] = "", dir[256] = "", inside[256] = "", other[256] = "";
    struct ostadix_lsm_status before, status;
    struct ostadix_lsm_set request, bad;
    if (!initial_root()) { errno = EPERM; goto done; }
    control = open(OSTADIX_LSM_CONTROL, O_RDWR | O_CLOEXEC);
    if (control < 0 || get_status(control, &before)) goto done;
    if (before.active) { errno = EBUSY; goto done; } /* Never replace an existing administrator policy. */
    if (!mkdtemp(base) || chmod(base, 0777)) goto done;
    snprintf(file, sizeof(file), "%s/file", base);
    snprintf(old, sizeof(old), "%s/old", base);
    snprintf(dir, sizeof(dir), "%s/dir", base);
    snprintf(inside, sizeof(inside), "%s/dir/inside", base);
    snprintf(other, sizeof(other), "%s/other", base);
    if (mkdir(dir, 0777) || chmod(dir, 0777)) goto done;
    filefd = make_file(file, 0666); innerfd = make_file(inside, 0666); otherfd = make_file(other, 0666);
    dirfd = open(dir, O_PATH | O_DIRECTORY | O_CLOEXEC);
    if (filefd < 0 || innerfd < 0 || otherfd < 0 || dirfd < 0) goto done;
    test_matrix("baseline", 0, file, inside, filefd, control);
    if (failures) goto done;
    request_init(&request); request.count = 2; request.fds[0] = filefd; request.fds[1] = dirfd;
    request.expected_generation = before.generation;
    bad = request; bad.abi_version++;
    check("reject_abi", rejected_set(control, &bad, EINVAL));
    bad = request; bad.flags = 1;
    check("reject_flags", rejected_set(control, &bad, EINVAL));
    bad = request; bad.reserved = 1;
    check("reject_reserved", rejected_set(control, &bad, EINVAL));
    bad = request; bad.count = 0;
    check("reject_empty", rejected_set(control, &bad, EINVAL));
    bad = request; bad.count = OSTADIX_LSM_MAX_INODES + 1;
    check("reject_overflow_count", rejected_set(control, &bad, EINVAL));
    bad = request; bad.fds[2] = filefd;
    check("reject_unused_descriptor", rejected_set(control, &bad, EINVAL));
    bad = request; bad.fds[1] = -1;
    check("reject_bad_descriptor", rejected_set(control, &bad, EBADF));
    bad = request; bad.fds[1] = filefd;
    check("reject_duplicate_inode", rejected_set(control, &bad, EEXIST));
    int pipes[2];
    if (pipe(pipes)) goto done;
    bad = request; bad.fds[1] = pipes[0];
    check("reject_pipe", rejected_set(control, &bad, EINVAL));
    close(pipes[0]); close(pipes[1]);
    check("reject_invalid_user_pointer", ioctl(control, OSTADIX_LSM_SET, (void *)(uintptr_t)1) == -1 && errno == EFAULT);
    check("reject_unknown_ioctl", ioctl(control, _IO('O', 0x7f), 0) == -1 && errno == ENOTTY);
    bad = request; bad.expected_generation++;
    check("reject_stale_set", rejected_set(control, &bad, ESTALE));
    int readonly = open(OSTADIX_LSM_CONTROL, O_RDONLY | O_CLOEXEC);
    check("readonly_control_open", readonly >= 0);
    if (readonly < 0) goto done;
    check("readonly_set_rejected", ioctl(readonly, OSTADIX_LSM_SET, &request) == -1 && errno == EBADF);
    check("readonly_clear_rejected", clear_generation(readonly, before.generation) == -1 && errno == EBADF);
    close(readonly);
    if (failures) goto done;
    pid_t provisioner = fork();
    if (provisioner == 0) _exit(ioctl(control, OSTADIX_LSM_SET, &request) ? 1 : 0);
    int provisioned = wait_child(provisioner) == 0;
    check("provisioning_child", provisioned);
    if (!provisioned) goto done;
    installed = 1;
    owned_generation = before.generation + 1;
    if (get_status(control, &status)) goto done;
    check("policy_survives_provisioner_exit", status.active && status.count == 2 && status.generation == before.generation + 1);
    if (!status.active || status.generation != owned_generation) goto done;
    check("nonproduction_policy_not_current", policy_current_at(control, base, &status) == 0 && status.active);
    check("stale_clear_preserves_policy", clear_generation(control, before.generation) == -1 && errno == ESTALE &&
          !get_status(control, &status) && status.active && status.generation == owned_generation);
    bad = request; bad.expected_generation = owned_generation;
    check("active_policy_immutable", ioctl(control, OSTADIX_LSM_SET, &bad) == -1 && errno == EBUSY);
    test_matrix("active", 1, file, inside, filefd, control);
    pid_t child = fork();
    if (child == 0) {
        if (set_credentials(1)) _exit(120);
        _exit(operation(OPEN, other, other, otherfd, control) ? 1 : 0);
    }
    check("unrelated_inode_allowed", wait_child(child) == 0);
    if (fchmod(otherfd, 0000)) goto done;
    child = fork();
    if (child == 0) {
        if (set_credentials(1)) _exit(120);
        int fd = open(other, O_RDONLY);
        _exit(fd < 0 && errno == EACCES ? 0 : 1);
    }
    check("dac_denial_preserved", wait_child(child) == 0);
    if (fchmod(otherfd, 0666)) goto done;
    check("status_counters", !get_status(control, &status) && status.denied[0] && status.denied[1] && status.denied[2]);
    if (rename(file, old)) goto done;
    int replacement = make_file(file, 0666);
    if (replacement < 0) goto done;
    close(replacement);
    child = fork();
    if (child == 0) {
        if (set_credentials(1)) _exit(120);
        int newfd = open(file, O_RDONLY);
        int oldfd = open(old, O_RDONLY); int err = errno;
        _exit(newfd >= 0 && oldfd < 0 && err == EPERM ? 0 : 1);
    }
    check("policy_tracks_inode_not_replacement_path", wait_child(child) == 0);
    struct stat target_stat;
    check("status_inode_identity", !fstat(filefd, &target_stat) && !get_status(control, &status) &&
          status.inodes[0].ino == (uint64_t)target_stat.st_ino &&
          status.inodes[0].dev == ((major(target_stat.st_dev) << 20) | minor(target_stat.st_dev)) &&
          status.inodes[0].kind == OSTADIX_LSM_REGULAR);
    struct ostadix_lsm_clear bad_clear = {.abi_version = OSTADIX_LSM_ABI_VERSION,
        .reserved = 1, .expected_generation = owned_generation};
    check("clear_reserved_argument", ioctl(control, OSTADIX_LSM_CLEAR, &bad_clear) == -1 && errno == EINVAL);
    if (clear_generation(control, owned_generation)) goto done;
    installed = 0;
    check("clear_synchronous_status", !get_status(control, &status) && !status.active && !status.count && status.generation == before.generation + 2);
    test_matrix("cleared", 0, old, inside, filefd, control);
    check("clear_idempotent", !clear_generation(control, before.generation + 2) &&
          !get_status(control, &status) && status.generation == before.generation + 2);
    request.expected_generation = before.generation + 2;
    if (ioctl(control, OSTADIX_LSM_SET, &request)) goto done;
    installed = 1; owned_generation = before.generation + 3;
    test_matrix("second_cycle", 1, old, inside, filefd, control);
    if (clear_generation(control, owned_generation)) goto done;
    installed = 0;
    check("second_cycle_cleared", !get_status(control, &status) && !status.active &&
          status.generation == before.generation + 4);
    if (test_production_status(control, base)) goto done;
    rc = failures ? 1 : 0;
done:
    if (rc && !failures) { perror("self-test"); check("self_test_completed", 0); }
    if (installed && clear_generation(control, owned_generation)) { perror("cleanup policy generation changed"); rc = 1; }
    if (filefd >= 0) close(filefd);
    if (dirfd >= 0) close(dirfd);
    if (innerfd >= 0) close(innerfd);
    if (otherfd >= 0) close(otherfd);
    if (control >= 0) close(control);
    if (*inside) unlink(inside);
    if (*file) unlink(file);
    if (*old) unlink(old);
    if (*other) unlink(other);
    if (*dir) rmdir(dir);
    if (*file) rmdir(base);
    printf("{\"checks\":%d,\"failures\":%d,\"passed\":%s}\n", checks, failures, rc ? "false" : "true");
    return rc;
}

int main(int argc, char **argv)
{
    setvbuf(stdout, NULL, _IONBF, 0);
#ifdef OSTADIX_QEMU_INIT
    (void)argc; (void)argv;
    if (getpid() != 1) { fputs("VM init requires PID 1\n", stderr); return 1; }
    mkdir("/sys", 0755); mkdir("/proc", 0755); mkdir("/tmp", 01777);
    int setup = mount("proc", "/proc", "proc", 0, NULL) ||
                mount("sysfs", "/sys", "sysfs", 0, NULL) ||
                mount("securityfs", "/sys/kernel/security", "securityfs", 0, NULL);
    int rc = setup ? 1 : self_test();
    puts(rc ? "OSTADIX_LSM_SELFTEST_FAIL" : "OSTADIX_LSM_SELFTEST_PASS");
    sync(); reboot(RB_POWER_OFF);
    for (;;) pause();
#else
    if (!initial_root()) { fputs("Requires all four initial-root UIDs\n", stderr); return 77; }
    if (argc == 2 && !strcmp(argv[1], "self-test")) return self_test();
    if (argc != 2 || (strcmp(argv[1], "activate") && strcmp(argv[1], "status") && strcmp(argv[1], "clear"))) {
        fputs("usage: ostadix-kernel-lsm activate|status|clear|self-test\n", stderr); return 2;
    }
    int control = open(OSTADIX_LSM_CONTROL, O_RDWR | O_CLOEXEC);
    if (control < 0) { perror("built-in Ostadix LSM unavailable"); return 1; }
    int rc = 0;
    if (!strcmp(argv[1], "activate")) {
        rc = activate_at(control, "/data/adb");
        if (rc) perror("Activation refused");
    }
    else if (!strcmp(argv[1], "clear")) {
        struct ostadix_lsm_status status;
        rc = get_status(control, &status) || clear_generation(control, status.generation) ? 1 : 0;
    }
    else {
        struct ostadix_lsm_status status;
        int current = policy_current_at(control, "/data/adb", &status);
        if (current < 0) { perror("Kernel status unavailable"); rc = 1; }
        else { printf("{\"active\":%s,\"policy_current\":%s,\"inodes\":%u,\"generation\":%llu,\"denied\":[%llu,%llu,%llu]}\n",
              status.active ? "true" : "false", current ? "true" : "false", status.count, (unsigned long long)status.generation,
              (unsigned long long)status.denied[0], (unsigned long long)status.denied[1],
              (unsigned long long)status.denied[2]); rc = current ? 0 : 1; }
    }
    close(control); return rc;
#endif
}
