/* SPDX-License-Identifier: GPL-2.0-only
 * Visible administrator-controlled service. No pinned BPF objects: exit detaches.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/fsuid.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/types.h>
#include <sys/un.h>
#include <sys/utsname.h>
#include <sys/wait.h>
#include <unistd.h>
#include "runtime.h"
#include "build_identity.h"

#define BASE "/data/adb/ostadix/kernel"
#define BINARY BASE "/ostadix-kernel-guard"
#define SOCKET BASE "/guard.sock"
#define LOCK "guard.lock"
#define DISABLE "guard.disabled"

static const char *targets[] = {
    "/data/adb/ostadix", BASE, BINARY,
    BASE "/ostadix-kernel-probe", BASE "/ostadix-process-identity"
};
#define TARGET_COUNT (sizeof(targets) / sizeof(targets[0]))
static struct stat identities[TARGET_COUNT];
static volatile sig_atomic_t stopping;
static void stop_signal(int signo) { (void)signo; stopping = 1; }

static int root_identity(void)
{
    uid_t r, e, s;
    return getresuid(&r, &e, &s) == 0 && r == 0 && e == 0 && s == 0 && setfsuid(-1) == 0;
}

static int safe_node(int fd, int directory)
{
    struct stat st;
    if (fstat(fd, &st) != 0) return -1;
    if ((directory ? !S_ISDIR(st.st_mode) : !S_ISREG(st.st_mode)) ||
            st.st_uid != 0 || st.st_gid != 0 || (st.st_mode & 0077) ||
            (!directory && st.st_nlink != 1)) { errno = EPERM; return -1; }
    return 0;
}

static int trusted_base(void)
{
    /* /data is Android-owned. All components below /data/adb must be root-private. */
    int fd = open("/data/adb", O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0 || safe_node(fd, 1) != 0) { if (fd >= 0) close(fd); return -1; }
    const char *components[] = {"ostadix", "kernel"};
    for (unsigned int i = 0; i < 2; i++) {
        int next = openat(fd, components[i], O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        close(fd); fd = next;
        if (fd < 0 || safe_node(fd, 1) != 0) { if (fd >= 0) close(fd); return -1; }
    }
    return fd;
}

static int disabled(int base)
{
    struct stat st;
    if (fstatat(base, DISABLE, &st, AT_SYMLINK_NOFOLLOW) != 0)
        return errno == ENOENT ? 0 : -1;
    if (!S_ISREG(st.st_mode) || st.st_uid || st.st_gid || st.st_nlink != 1 ||
            (st.st_mode & 0077)) { errno = EPERM; return -1; }
    return 1;
}

static int running_own_install(void)
{
    char path[512];
    ssize_t n = readlink("/proc/self/exe", path, sizeof(path) - 1);
    if (n < 0 || (size_t)n >= sizeof(path) - 1) return -1;
    path[n] = 0;
    if (strcmp(path, BINARY) != 0) { errno = EPERM; return -1; }
    struct utsname u;
    if (uname(&u) != 0 || strcmp(u.release, BUILD_KERNEL_RELEASE) != 0) {
        errno = EPROTONOSUPPORT; return -1;
    }
    return 0;
}

static void socket_address(struct sockaddr_un *address)
{
    memset(address, 0, sizeof(*address));
    address->sun_family = AF_UNIX;
    memcpy(address->sun_path, SOCKET, sizeof(SOCKET));
}

static int current_policy(void)
{
    for (unsigned int i = 0; i < TARGET_COUNT; i++) {
        struct stat st;
        if (lstat(targets[i], &st) != 0 || st.st_dev != identities[i].st_dev ||
                st.st_ino != identities[i].st_ino || st.st_uid || st.st_gid || (st.st_mode & 0077))
            return 0;
    }
    return 1;
}

static int serve(int ready)
{
    int base = -1, lock = -1, listener = -1, rc = 1, bound = 0;
    struct guard_runtime *guard = NULL;
    if (running_own_install() != 0 || (base = trusted_base()) < 0) goto done;
    if (disabled(base) != 0) goto done;
    lock = openat(base, LOCK, O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (lock < 0 || safe_node(lock, 0) != 0 || flock(lock, LOCK_EX | LOCK_NB) != 0) goto done;
    guard = guard_new();
    if (!guard) goto done;
    for (unsigned int i = 0; i < TARGET_COUNT; i++) {
        int fd = open(targets[i], O_PATH | O_NOFOLLOW | O_CLOEXEC);
        if (fd < 0) goto done;
        int ok = safe_node(fd, i < 2) == 0 && fstat(fd, &identities[i]) == 0 &&
            guard_add_fd(guard, fd) == 0;
        close(fd);
        if (!ok) goto done;
    }
    if (guard_attach(guard) != 0) goto done;
    listener = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (listener < 0) goto done;
    /* Lock ownership establishes that only a stale socket from this service can remain. */
    struct stat stale;
    if (fstatat(base, "guard.sock", &stale, AT_SYMLINK_NOFOLLOW) == 0) {
        if (!S_ISSOCK(stale.st_mode) || stale.st_uid || stale.st_gid ||
                unlinkat(base, "guard.sock", 0) != 0) goto done;
    } else if (errno != ENOENT) goto done;
    struct sockaddr_un address;
    socket_address(&address);
    if (bind(listener, (struct sockaddr *)&address, sizeof(address)) != 0) goto done;
    bound = 1;
    if (fchmodat(base, "guard.sock", 0600, 0) != 0 || listen(listener, 4) != 0) goto done;
    if (ready >= 0) { char ok = '1'; if (write(ready, &ok, 1) != 1) goto done; close(ready); ready = -1; }
    rc = 0;
    while (!stopping) {
        struct pollfd pollfd = {.fd = listener, .events = POLLIN};
        int events = poll(&pollfd, 1, -1);
        if (events < 0) { if (errno == EINTR) continue; rc = 1; break; }
        if (!(pollfd.revents & POLLIN)) { rc = 1; break; }
        int peer = accept4(listener, NULL, NULL, SOCK_CLOEXEC);
        if (peer < 0) { if (errno == EINTR) continue; rc = 1; break; }
        struct ucred credentials;
        socklen_t length = sizeof(credentials);
        struct timeval timeout = {.tv_sec = 1};
        if (getsockopt(peer, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0 ||
                length != sizeof(credentials) || credentials.uid != 0 ||
                setsockopt(peer, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
                setsockopt(peer, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) {
            close(peer); continue;
        }
        char command[16] = {0};
        ssize_t n = 0, part;
        while (n < (ssize_t)sizeof(command) - 1) {
            part = recv(peer, command + n, sizeof(command) - 1 - (size_t)n, 0);
            if (part <= 0) break;
            n += part;
            if (memchr(command, '\n', (size_t)n)) break;
        }
        if (n == 5 && memcmp(command, "stop\n", 5) == 0) stopping = 1;
        if ((n == 7 && memcmp(command, "status\n", 7) == 0) || stopping) {
            uint64_t counts[GUARD_HOOKS] = {0};
            int readable = guard_counts(guard, counts) == 0;
            dprintf(peer, "{\"active\":true,\"stopping\":%s,\"pid\":%ld,\"hooks\":3,"
                    "\"protected_inodes\":%zu,\"policy_current\":%s,\"counters_readable\":%s,"
                    "\"denied\":[%llu,%llu,%llu],\"source_sha256\":\"%s\"}\n",
                    stopping ? "true" : "false", (long)getpid(), TARGET_COUNT,
                    current_policy() ? "true" : "false", readable ? "true" : "false",
                    (unsigned long long)counts[0], (unsigned long long)counts[1],
                    (unsigned long long)counts[2], BUILD_SOURCE_SHA256);
        }
        close(peer);
    }
done:
    if (listener >= 0) close(listener);
    if (bound) unlinkat(base, "guard.sock", 0);
    guard_destroy(guard);
    if (lock >= 0) close(lock);
    if (base >= 0) close(base);
    if (ready >= 0) { char no = '0'; if (write(ready, &no, 1) != 1) rc = 1; close(ready); }
    return rc;
}

static int request(const char *command, int output)
{
    int base = trusted_base();
    if (base < 0) return -1;
    int off = disabled(base);
    close(base);
    if (off < 0) return -1;
    int fd = socket(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0);
    if (fd < 0) return -1;
    struct sockaddr_un address;
    socket_address(&address);
    if (connect(fd, (struct sockaddr *)&address, sizeof(address)) != 0) { close(fd); return -1; }
    struct ucred credentials;
    socklen_t length = sizeof(credentials);
    struct timeval timeout = {.tv_sec = 3};
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &credentials, &length) != 0 ||
            length != sizeof(credentials) || credentials.uid != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, sizeof(timeout)) != 0 ||
            setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, sizeof(timeout)) != 0) { close(fd); return -1; }
    size_t size = strlen(command);
    if (send(fd, command, size, MSG_NOSIGNAL) != (ssize_t)size) { close(fd); return -1; }
    shutdown(fd, SHUT_WR);
    char response[1024];
    ssize_t total = 0, n;
    while (total < (ssize_t)sizeof(response) - 1 &&
            (n = recv(fd, response + total, sizeof(response) - 1 - (size_t)total, 0)) > 0) total += n;
    close(fd);
    if (total <= 0 || response[total - 1] != '\n') return -1;
    response[total] = 0;
    if (!strstr(response, "\"active\":true") || !strstr(response, "\"hooks\":3")) return -1;
    int healthy = 1;
    if (!strcmp(command, "status\n") && (!strstr(response, "\"stopping\":false") ||
            !strstr(response, "\"policy_current\":true") ||
            !strstr(response, "\"counters_readable\":true") || !strstr(response, BUILD_SOURCE_SHA256))) healthy = 0;
    if (!strcmp(command, "stop\n") && !strstr(response, "\"stopping\":true")) return -1;
    if (output) fputs(response, stdout);
    return healthy ? 0 : 1;
}

static int start(void)
{
    if (request("status\n", 0) == 0) return request("status\n", 1) == 0 ? 0 : 1;
    int base = trusted_base();
    if (base < 0 || running_own_install() != 0) { if (base >= 0) close(base); return 1; }
    int off = disabled(base);
    if (off < 0 || (off == 1 && (unlinkat(base, DISABLE, 0) != 0 || fsync(base) != 0))) {
        close(base); return 1;
    }
    close(base);
    int channel[2];
    if (pipe2(channel, O_CLOEXEC) != 0) return 1;
    pid_t child = fork();
    if (child < 0) { close(channel[0]); close(channel[1]); return 1; }
    if (!child) {
        close(channel[0]);
        if (setsid() < 0 || chdir("/") != 0) _exit(1);
        int null = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (null < 0) _exit(1);
        for (int i = 0; i < 3; i++) if (dup2(null, i) < 0) _exit(1);
        if (null > 2) close(null);
        _exit(serve(channel[1]));
    }
    close(channel[1]);
    struct pollfd waiter = {.fd = channel[0], .events = POLLIN};
    char result = 0;
    int ok = poll(&waiter, 1, 15000) > 0 && read(channel[0], &result, 1) == 1 && result == '1';
    close(channel[0]);
    if (!ok) {
        /* This unreaped child cannot have its PID reused. No external process target. */
        kill(child, SIGTERM);
        kill(child, SIGKILL);
        while (waitpid(child, NULL, 0) < 0 && errno == EINTR) {}
        return 1;
    }
    return request("status\n", 1) == 0 ? 0 : 1;
}

int main(int argc, char **argv)
{
    if (argc != 2 || (strcmp(argv[1], "start") && strcmp(argv[1], "run") &&
            strcmp(argv[1], "status") && strcmp(argv[1], "stop") && strcmp(argv[1], "self-test"))) {
        fprintf(stderr, "Usage: ostadix-kernel-guard start|run|status|stop|self-test\n"); return 64;
    }
    if (!root_identity()) { fprintf(stderr, "Initial root identity required.\n"); return 77; }
    clearenv();
    umask(0077);
    if (prctl(PR_SET_DUMPABLE, 0) != 0) return 1;
    struct sigaction action = {.sa_handler = stop_signal};
    sigemptyset(&action.sa_mask);
    if (sigaction(SIGTERM, &action, NULL) || sigaction(SIGINT, &action, NULL)) return 1;
    signal(SIGPIPE, SIG_IGN);
    if (!strcmp(argv[1], "self-test")) return guard_self_test();
    if (!strcmp(argv[1], "start")) return start();
    if (!strcmp(argv[1], "run")) return serve(-1);
    if (!strcmp(argv[1], "status")) {
        int status = request("status\n", 1);
        if (status >= 0) return status;
        puts("{\"active\":null,\"reason\":\"service_unavailable_or_unhealthy\"}"); return 1;
    }
    /* Stop is durable across boot. Root can explicitly start again. */
    int base = trusted_base();
    if (base < 0) return 1;
    int fd = openat(base, DISABLE, O_WRONLY | O_CREAT | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0 || safe_node(fd, 0) != 0 || fsync(fd) != 0 || fsync(base) != 0) {
        if (fd >= 0) close(fd);
        close(base); return 1;
    }
    close(fd); close(base);
    if (request("stop\n", 1) != 0) {
        puts("{\"active\":null,\"disabled\":true,\"reason\":\"stop_acknowledgement_unavailable\"}");
        return 1;
    }
    return 0;
}
