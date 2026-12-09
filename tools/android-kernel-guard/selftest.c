/* SPDX-License-Identifier: GPL-2.0-only
 * Actual-kernel controls on disposable fixtures; never changes live policy paths.
 */
#define _GNU_SOURCE
#include <linux/bpf.h>
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/fsuid.h>
#include <sys/mman.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include "runtime.h"

#define TEST_UID 65534
#define CHILD_TIMEOUT_MS 5000

enum operation { OPEN_READ, OPEN_WRITE, READ_FD, WRITE_FD, MMAP_FD };
enum credentials { CREDS_USER, CREDS_ROOT, CREDS_REAL_NONROOT, CREDS_FS_NONROOT };
struct result { int setup_errno, operation_errno, success; unsigned int uid, euid, suid, fsuid; };
struct tally { unsigned int cases, failed; };

static long long now_ms(void)
{
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (long long)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int poll_exit(int pidfd, long long deadline)
{
    struct pollfd pfd = {.fd = pidfd, .events = POLLIN};
    for (;;) {
        long long now = now_ms();
        if (now < 0) return -1;
        if (now >= deadline) return 0;
        int rc = poll(&pfd, 1, (int)(deadline - now));
        if (rc > 0 && (pfd.revents & POLLIN)) return 1;
        if (rc == 0) return 0;
        if (rc < 0 && errno == EINTR) continue;
        if (rc > 0) errno = EIO;
        return -1;
    }
}

/* Close inherited map/link/lifetime FDs, retaining only this child's explicit
 * communication and fixture descriptors. This child must not prolong a guard.
 */
static int close_except(int gate, int output, int fixture)
{
    unsigned int keep[3];
    size_t count = 0;
    if (gate >= 3) keep[count++] = (unsigned int)gate;
    if (output >= 3) keep[count++] = (unsigned int)output;
    if (fixture >= 3) keep[count++] = (unsigned int)fixture;
    for (size_t i = 0; i < count; i++)
        for (size_t j = i + 1; j < count; j++)
            if (keep[j] < keep[i]) { unsigned int n = keep[i]; keep[i] = keep[j]; keep[j] = n; }
    unsigned int first = 3;
    for (size_t i = 0; i < count; i++) {
        if (keep[i] < first) continue;
        if (first < keep[i] && syscall(SYS_close_range, first, keep[i] - 1, 0) != 0) return -1;
        first = keep[i] + 1;
    }
    return syscall(SYS_close_range, first, UINT_MAX, 0);
}

static void child_operation(int gate, int output, int fixture, const char *path,
        enum operation op, enum credentials identity)
{
    struct result result = {0};
    char ready = 0;
    if (close_except(gate, output, fixture) != 0) result.setup_errno = errno;
    ssize_t received;
    do { received = read(gate, &ready, 1); } while (received < 0 && errno == EINTR);
    close(gate);
    /* Parent owns a pidfd before permitting any test operation. */
    if (received != 1 || ready != 'G') _exit(125);
    if (!result.setup_errno && identity == CREDS_USER &&
            (setgroups(0, NULL) != 0 || setresgid(TEST_UID, TEST_UID, TEST_UID) != 0 ||
             setresuid(TEST_UID, TEST_UID, TEST_UID) != 0)) result.setup_errno = errno;
    if (!result.setup_errno && identity == CREDS_REAL_NONROOT &&
            setresuid(TEST_UID, 0, 0) != 0) result.setup_errno = errno;
    if (!result.setup_errno && identity == CREDS_FS_NONROOT) (void)setfsuid(TEST_UID);
    uid_t real, effective, saved;
    if (getresuid(&real, &effective, &saved) != 0) result.setup_errno = errno;
    else { result.uid = real; result.euid = effective; result.suid = saved; }
    result.fsuid = (unsigned int)setfsuid((uid_t)-1);
    unsigned int expected_real = identity == CREDS_USER || identity == CREDS_REAL_NONROOT ? TEST_UID : 0;
    unsigned int expected_effective = identity == CREDS_USER ? TEST_UID : 0;
    unsigned int expected_fs = identity == CREDS_USER || identity == CREDS_FS_NONROOT ? TEST_UID : 0;
    if (!result.setup_errno && (result.uid != expected_real || result.euid != expected_effective ||
            result.suid != expected_effective || result.fsuid != expected_fs)) result.setup_errno = EACCES;
    if (!result.setup_errno) {
        errno = 0;
        if (op == OPEN_READ || op == OPEN_WRITE) {
            int fd = openat(fixture, path, (op == OPEN_READ ? O_RDONLY : O_WRONLY) | O_NOFOLLOW | O_CLOEXEC);
            result.operation_errno = fd < 0 ? errno : 0;
            result.success = fd >= 0;
            if (fd >= 0) close(fd);
        } else if (op == READ_FD || op == WRITE_FD) {
            char byte = 'x';
            ssize_t n = op == READ_FD ? pread(fixture, &byte, 1, 0) : pwrite(fixture, &byte, 1, 0);
            result.operation_errno = n < 0 ? errno : 0;
            result.success = n == 1;
        } else {
            void *mapping = mmap(NULL, 4096, PROT_READ, MAP_PRIVATE, fixture, 0);
            result.operation_errno = mapping == MAP_FAILED ? errno : 0;
            result.success = mapping != MAP_FAILED;
            if (mapping != MAP_FAILED) {
                volatile unsigned char observed = *(volatile unsigned char *)mapping;
                (void)observed;
                if (munmap(mapping, 4096) != 0) {
                    result.success = 0;
                    result.operation_errno = errno;
                }
            }
        }
    }
    ssize_t written;
    do { written = write(output, &result, sizeof(result)); } while (written < 0 && errno == EINTR);
    _exit(written == (ssize_t)sizeof(result) ? 0 : 126);
}

static bool run_case(struct tally *tally, const char *name, const char *path,
        int fixture, enum operation op, enum credentials identity, bool denied)
{
    int gate[2] = {-1, -1}, output[2] = {-1, -1};
    int pidfd = -1, status = 0, failure = 0;
    struct result result = {0};
    bool timed_out = false, passed = false, child_reaped = false;
    pid_t child = -1;
    if (pipe2(gate, O_CLOEXEC) != 0 || pipe2(output, O_CLOEXEC) != 0) { failure = errno; goto done; }
    child = fork();
    if (child < 0) { failure = errno; goto done; }
    if (child == 0) child_operation(gate[0], output[1], fixture, path, op, identity);
    close(gate[0]); gate[0] = -1;
    close(output[1]); output[1] = -1;
    pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    if (pidfd < 0) failure = errno;
    else {
        char go = 'G';
        if (write(gate[1], &go, 1) != 1) failure = errno ? errno : EIO;
    }
    close(gate[1]); gate[1] = -1;
    if (pidfd >= 0) {
        long long begin = now_ms();
        if (begin < 0) failure = errno ? errno : EIO;
        int exited = failure ? -1 : poll_exit(pidfd, begin + CHILD_TIMEOUT_MS);
        if (exited < 0 && !failure) failure = errno ? errno : EIO;
        if (exited == 0) timed_out = true;
        if (failure || timed_out) {
            syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0);
            long long cleanup_begin = now_ms();
            if (cleanup_begin >= 0) poll_exit(pidfd, cleanup_begin + CHILD_TIMEOUT_MS);
        }
    }
    /* The child has never been reaped elsewhere. If pidfd_open failed it only
     * saw a closed gate and exits without operating on a fixture. */
    pid_t reaped;
    long long reap_begin = now_ms();
    do {
        reaped = waitpid(child, &status, WNOHANG);
        if (reaped != 0 && !(reaped < 0 && errno == EINTR)) break;
        long long now = now_ms();
        if (reap_begin < 0 || now < 0 || now - reap_begin >= CHILD_TIMEOUT_MS) break;
        struct timespec pause = {.tv_sec = 0, .tv_nsec = 1000000};
        nanosleep(&pause, NULL);
    } while (true);
    child_reaped = reaped == child;
    if (!child_reaped) failure = reaped < 0 ? errno : ETIMEDOUT;
    if (!failure && !timed_out && WIFEXITED(status) && WEXITSTATUS(status) == 0) {
        ssize_t received;
        do { received = read(output[0], &result, sizeof(result)); } while (received < 0 && errno == EINTR);
        if (received != (ssize_t)sizeof(result)) failure = EIO;
        else passed = !result.setup_errno && (denied ?
            (!result.success && result.operation_errno == EPERM) :
            (result.success && !result.operation_errno));
    }
done:
    if (pidfd >= 0) close(pidfd);
    for (int i = 0; i < 2; i++) { if (gate[i] >= 0) close(gate[i]); if (output[i] >= 0) close(output[i]); }
    tally->cases++;
    if (!passed) tally->failed++;
    printf("{\"test\":\"%s\",\"passed\":%s,\"expected_denial\":%s,\"errno\":%d,"
           "\"setup_errno\":%d,\"harness_errno\":%d,\"timed_out\":%s,\"child_reaped\":%s,"
           "\"uid\":%u,\"euid\":%u,\"suid\":%u,\"fsuid\":%u}\n",
            name, passed ? "true" : "false", denied ? "true" : "false", result.operation_errno,
            result.setup_errno, failure, timed_out ? "true" : "false", child_reaped ? "true" : "false",
            result.uid, result.euid, result.suid, result.fsuid);
    return passed;
}

static void mixed_root_controls(struct tally *tally, const char *phase, int directory,
        const char *path, int fixture, bool denied)
{
    static const enum credentials identities[] = {CREDS_REAL_NONROOT, CREDS_FS_NONROOT};
    static const char *names[] = {"real_nonroot", "fs_nonroot"};
    char name[96];
    for (unsigned int i = 0; i < 2; i++) {
        snprintf(name, sizeof(name), "%s_%s_open", phase, names[i]);
        run_case(tally, name, path, directory, OPEN_READ, identities[i], denied);
        snprintf(name, sizeof(name), "%s_%s_read", phase, names[i]);
        run_case(tally, name, NULL, fixture, READ_FD, identities[i], denied);
        snprintf(name, sizeof(name), "%s_%s_mmap", phase, names[i]);
        run_case(tally, name, NULL, fixture, MMAP_FD, identities[i], denied);
    }
}

static void check(struct tally *tally, const char *name, bool passed)
{
    tally->cases++;
    if (!passed) tally->failed++;
    printf("{\"test\":\"%s\",\"passed\":%s}\n", name, passed ? "true" : "false");
}

static int make_file(int directory, const char *name)
{
    int fd = openat(directory, name, O_CREAT | O_EXCL | O_RDWR | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (ftruncate(fd, 4096) != 0 || fchmod(fd, 0666) != 0) { int error = errno; close(fd); errno = error; return -1; }
    return fd;
}

int guard_self_test(void)
{
    struct tally tally = {0};
    struct guard_runtime *guard = NULL;
    char directory[] = "/data/local/tmp/ostadix-guard-test-XXXXXX";
    const char *protected_path = "protected-file", *control_path = "unprotected-file", *nested_path = "nested-file";
    int dirfd = -1, nested_dirfd = -1, protected_fd = -1, control_fd = -1, nested_fd = -1;
    bool created = false;
    bool detach_verified = false;
    bool signal_saved = false;
    struct sigaction old_pipe, ignore_pipe = {.sa_handler = SIG_IGN};
    int error = 0;
    if (getuid() != 0 || geteuid() != 0) { errno = EPERM; goto fail; }
    if (sigemptyset(&ignore_pipe.sa_mask) != 0 || sigaction(SIGPIPE, &ignore_pipe, &old_pipe) != 0) goto fail;
    signal_saved = true;
    if (!mkdtemp(directory)) goto fail;
    created = true;
    dirfd = open(directory, O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dirfd < 0 || fchmod(dirfd, 01777) != 0) goto fail;
    if (mkdirat(dirfd, "protected-directory", 0755) != 0) goto fail;
    nested_dirfd = openat(dirfd, "protected-directory", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (nested_dirfd < 0 || fchmod(nested_dirfd, 0755) != 0) goto fail;
    protected_fd = make_file(dirfd, "protected-file");
    control_fd = make_file(dirfd, "unprotected-file");
    nested_fd = make_file(nested_dirfd, "nested-file");
    if (protected_fd < 0 || control_fd < 0 || nested_fd < 0) goto fail;
    run_case(&tally, "baseline_protected_open", protected_path, dirfd, OPEN_READ, CREDS_USER, false);
    run_case(&tally, "baseline_protected_write_open", protected_path, dirfd, OPEN_WRITE, CREDS_USER, false);
    run_case(&tally, "baseline_preopened_read", NULL, protected_fd, READ_FD, CREDS_USER, false);
    run_case(&tally, "baseline_preopened_write", NULL, protected_fd, WRITE_FD, CREDS_USER, false);
    run_case(&tally, "baseline_preopened_mmap", NULL, protected_fd, MMAP_FD, CREDS_USER, false);
    run_case(&tally, "baseline_directory_search", nested_path, nested_dirfd, OPEN_READ, CREDS_USER, false);
    run_case(&tally, "baseline_control_open", control_path, dirfd, OPEN_READ, CREDS_USER, false);
    run_case(&tally, "baseline_control_mmap", NULL, control_fd, MMAP_FD, CREDS_USER, false);
    mixed_root_controls(&tally, "baseline", dirfd, protected_path, protected_fd, false);
    /* A DAC/SELinux baseline rejection must never count as eBPF enforcement. */
    if (tally.failed) { error = EACCES; goto cleanup; }
    for (unsigned int cycle = 0; cycle < 2; cycle++) {
        guard = guard_new();
        if (!guard || guard_add_fd(guard, protected_fd) != 0 ||
                guard_add_fd(guard, nested_dirfd) != 0 || guard_attach(guard) != 0) goto fail;
        printf("{\"cycle\":%u,\"attached\":true}\n", cycle + 1);
        struct guard_key key = {0};
        unsigned int value = 1;
        errno = 0;
        union bpf_attr update = { .map_fd = (uint32_t)guard_map_fd(guard),
            .key = (uint64_t)(uintptr_t)&key, .value = (uint64_t)(uintptr_t)&value, .flags = BPF_ANY };
        int updated = (int)syscall(SYS_bpf, BPF_MAP_UPDATE_ELEM, &update, sizeof(update));
        check(&tally, "frozen_map_rejects_update", updated != 0 && errno == EPERM);
        run_case(&tally, "guarded_open", protected_path, dirfd, OPEN_READ, CREDS_USER, true);
        run_case(&tally, "guarded_write_open", protected_path, dirfd, OPEN_WRITE, CREDS_USER, true);
        run_case(&tally, "guarded_preopened_read", NULL, protected_fd, READ_FD, CREDS_USER, true);
        run_case(&tally, "guarded_preopened_write", NULL, protected_fd, WRITE_FD, CREDS_USER, true);
        run_case(&tally, "guarded_preopened_mmap", NULL, protected_fd, MMAP_FD, CREDS_USER, true);
        run_case(&tally, "guarded_directory_search", nested_path, nested_dirfd, OPEN_READ, CREDS_USER, true);
        run_case(&tally, "unguarded_open", control_path, dirfd, OPEN_READ, CREDS_USER, false);
        run_case(&tally, "unguarded_read", NULL, control_fd, READ_FD, CREDS_USER, false);
        run_case(&tally, "unguarded_write", NULL, control_fd, WRITE_FD, CREDS_USER, false);
        run_case(&tally, "unguarded_mmap", NULL, control_fd, MMAP_FD, CREDS_USER, false);
        run_case(&tally, "root_protected_open", protected_path, dirfd, OPEN_READ, CREDS_ROOT, false);
        run_case(&tally, "root_protected_read", NULL, protected_fd, READ_FD, CREDS_ROOT, false);
        run_case(&tally, "root_protected_write", NULL, protected_fd, WRITE_FD, CREDS_ROOT, false);
        run_case(&tally, "root_protected_mmap", NULL, protected_fd, MMAP_FD, CREDS_ROOT, false);
        run_case(&tally, "root_directory_search", nested_path, nested_dirfd, OPEN_READ, CREDS_ROOT, false);
        mixed_root_controls(&tally, "guarded", dirfd, protected_path, protected_fd, true);
        uint64_t counts[GUARD_HOOKS] = {0};
        check(&tally, "each_hook_counted_denials", guard_counts(guard, counts) == 0 &&
                counts[GUARD_INODE] > 0 && counts[GUARD_FILE] > 0 && counts[GUARD_MMAP] > 0);
        printf("{\"cycle\":%u,\"denied\":[%llu,%llu,%llu]}\n", cycle + 1,
                (unsigned long long)counts[0], (unsigned long long)counts[1], (unsigned long long)counts[2]);
        guard_destroy(guard); guard = NULL;
        run_case(&tally, "detached_open", protected_path, dirfd, OPEN_READ, CREDS_USER, false);
        run_case(&tally, "detached_preopened_read", NULL, protected_fd, READ_FD, CREDS_USER, false);
        run_case(&tally, "detached_preopened_write", NULL, protected_fd, WRITE_FD, CREDS_USER, false);
        run_case(&tally, "detached_preopened_mmap", NULL, protected_fd, MMAP_FD, CREDS_USER, false);
        run_case(&tally, "detached_directory_search", nested_path, nested_dirfd, OPEN_READ, CREDS_USER, false);
        mixed_root_controls(&tally, "detached", dirfd, protected_path, protected_fd, false);
        if (tally.failed) break;
        detach_verified = cycle == 1;
    }
    goto cleanup;
fail:
    error = errno ? errno : EIO;
cleanup:
    guard_destroy(guard);
    if (protected_fd >= 0) close(protected_fd);
    if (control_fd >= 0) close(control_fd);
    if (nested_fd >= 0) close(nested_fd);
    bool cleaned = true;
    if (nested_dirfd >= 0) {
        if (unlinkat(nested_dirfd, "nested-file", 0) != 0 && errno != ENOENT) cleaned = false;
        close(nested_dirfd);
    }
    if (dirfd >= 0) {
        if (unlinkat(dirfd, "protected-file", 0) != 0 && errno != ENOENT) cleaned = false;
        if (unlinkat(dirfd, "unprotected-file", 0) != 0 && errno != ENOENT) cleaned = false;
        if (unlinkat(dirfd, "protected-directory", AT_REMOVEDIR) != 0 && errno != ENOENT) cleaned = false;
        close(dirfd);
    }
    if (created && rmdir(directory) != 0) cleaned = false;
    if (signal_saved && sigaction(SIGPIPE, &old_pipe, NULL) != 0) cleaned = false;
    bool passed = error == 0 && tally.failed == 0 && cleaned && detach_verified;
    printf("{\"self_test\":true,\"passed\":%s,\"cases\":%u,\"failed\":%u,"
           "\"harness_errno\":%d,\"fixtures_removed\":%s,\"guard_cleanup_requested\":true,"
           "\"guard_detached_verified\":%s}\n",
            passed ? "true" : "false", tally.cases, tally.failed, error, cleaned ? "true" : "false",
            detach_verified ? "true" : "false");
    return passed ? 0 : 1;
}
