/* SPDX-License-Identifier: GPL-2.0-only
 * Read-only identity/liveness evidence for a model-residency reservation.
 * No process signals or policy changes. Errors never establish owner death.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/syscall.h>
#include <unistd.h>

static bool decimal(const char *s, unsigned long long max, unsigned long long *value) {
    if (!s || !*s) return false;
    unsigned long long n = 0;
    for (; *s; ++s) {
        if (*s < '0' || *s > '9') return false;
        unsigned digit = (unsigned)(*s - '0');
        if (n > (max - digit) / 10) return false;
        n = n * 10 + digit;
    }
    *value = n;
    return true;
}

static bool uuid(const char *s) {
    if (strlen(s) != 36) return false;
    for (int i = 0; i < 36; ++i) {
        if (i == 8 || i == 13 || i == 18 || i == 23) {
            if (s[i] != '-') return false;
        } else if (!((s[i] >= '0' && s[i] <= '9') || (s[i] >= 'a' && s[i] <= 'f'))) {
            return false;
        }
    }
    return true;
}

static bool read_bounded(int dir, const char *name, char *buffer, size_t capacity) {
    int fd = openat(dir, name, O_RDONLY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return false;
    size_t used = 0;
    bool complete = false;
    while (used < capacity - 1) {
        ssize_t n = read(fd, buffer + used, capacity - 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) break;
        if (n == 0) { complete = true; break; }
        used += (size_t)n;
    }
    buffer[used] = '\0';
    close(fd);
    return complete;
}

static bool start_ticks(int dir, unsigned long long *ticks) {
    char buffer[8192];
    if (!read_bounded(dir, "stat", buffer, sizeof(buffer))) return false;
    /* comm may contain spaces, newlines, and ')'; fields follow its last ')'. */
    char *end = strrchr(buffer, ')');
    if (!end || end[1] != ' ') return false;
    char *save = NULL;
    char *token = strtok_r(end + 2, " \t\n", &save);
    for (unsigned field = 3; token; ++field, token = strtok_r(NULL, " \t\n", &save)) {
        if (field == 22) return decimal(token, ULLONG_MAX, ticks) && *ticks > 0;
    }
    return false;
}

static bool process_uid(int dir, unsigned long long *uid) {
    char buffer[8192];
    if (!read_bounded(dir, "status", buffer, sizeof(buffer))) return false;
    char *line = strstr(buffer, "\nUid:");
    if (!line) return false;
    line += 5;
    char *end = strchr(line, '\n');
    if (!end) return false;
    *end = '\0';
    char *save = NULL;
    char *token = strtok_r(line, " \t", &save);
    unsigned count = 0;
    for (; token; token = strtok_r(NULL, " \t", &save), ++count) {
        unsigned long long current;
        if (count >= 4 || !decimal(token, UINT_MAX, &current)) return false;
        if (count == 0) *uid = current;
        else if (current != *uid) return false;
    }
    return count == 4;
}

static int exited(int fd) {
    struct pollfd p = {.fd = fd, .events = POLLIN};
    int rc;
    do { rc = poll(&p, 1, 0); } while (rc < 0 && errno == EINTR);
    if (rc < 0 || (p.revents & (POLLERR | POLLNVAL))) return -1;
    if (p.revents & (POLLIN | POLLHUP)) return 1;
    return rc == 0 ? 0 : -1;
}

int main(int argc, char **argv) {
    unsigned long long pid, expected_ticks, expected_uid;
    if ((argc != 4 && argc != 5) ||
        !decimal(argv[1], INT_MAX, &pid) || pid == 0 ||
        !decimal(argv[2], ULLONG_MAX, &expected_ticks) || expected_ticks == 0 ||
        !decimal(argv[3], UINT_MAX, &expected_uid) ||
        (argc == 5 && !uuid(argv[4]))) {
        fputs("Usage: ostadix-process-identity PID START_TICKS EXPECTED_UID [BOOT_ID]\n", stderr);
        return 64;
    }
    if (geteuid() != 0) {
        fputs("Root identity required; no process inspection performed.\n", stderr);
        return 77;
    }
    const char *state = "unknown", *reason = "boot_id_unreadable";
    char boot[64] = {0}, path[64];
    int pidfd = -1, dir = -1;
    unsigned long long actual_ticks = 0, actual_uid = 0;
    bool ticks_known = false, uid_known = false, boot_known = false;
    int code = 1;
    if (!read_bounded(AT_FDCWD, "/proc/sys/kernel/random/boot_id", boot, sizeof(boot))) goto done;
    boot[strcspn(boot, "\n")] = '\0';
    if (!uuid(boot)) { boot[0] = '\0'; goto done; }
    boot_known = true;
    if (argc == 5 && strcmp(boot, argv[4]) != 0) {
        state = "dead"; reason = "different_boot"; code = 0; goto done;
    }
    /* Bind proc reads to this process directory before opening the pidfd. */
    snprintf(path, sizeof(path), "/proc/%llu", pid);
    dir = open(path, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    do { pidfd = syscall(__NR_pidfd_open, (pid_t)pid, 0); } while (pidfd < 0 && errno == EINTR);
    if (pidfd < 0) {
        reason = "pidfd_open_failed";
        if (errno == ESRCH) { state = "dead"; reason = "pid_absent"; code = 0; }
        goto done;
    }
    reason = "process_identity_unreadable";
    if (dir < 0 || !start_ticks(dir, &actual_ticks)) goto done;
    ticks_known = true;
    if (actual_ticks != expected_ticks) {
        state = "dead"; reason = "different_start_ticks"; code = 0; goto done;
    }
    if (!process_uid(dir, &actual_uid)) goto done;
    uid_known = true;
    if (actual_uid != expected_uid) { reason = "uid_mismatch"; goto done; }
    /* Reads through the already-open proc directory cannot follow PID reuse.
     * If its task disappeared before pidfd_open, these reads fail closed. */
    int dead = exited(pidfd);
    if (dead < 0) { reason = "pidfd_poll_failed"; goto done; }
    if (dead) { state = "dead"; reason = "matched_process_exited"; }
    else { state = "alive"; reason = "identity_matches"; }
    code = 0;
done:
    if (dir >= 0) close(dir);
    if (pidfd >= 0) close(pidfd);
    char uid_text[32] = "null", ticks_text[32] = "null";
    if (uid_known) snprintf(uid_text, sizeof(uid_text), "%llu", actual_uid);
    if (ticks_known) snprintf(ticks_text, sizeof(ticks_text), "%llu", actual_ticks);
    /* All strings are fixed literals or a validated hexadecimal UUID. */
    printf("{\"state\":\"%s\",\"reason\":\"%s\",\"pid\":%llu,\"uid\":%s,\"start_ticks\":%s,\"boot_id\":%s%s%s,\"expected_uid\":%llu,\"expected_start_ticks\":%llu}\n",
        state, reason, pid, uid_text, ticks_text, boot_known ? "\"" : "null",
        boot_known ? boot : "", boot_known ? "\"" : "", expected_uid, expected_ticks);
    return code;
}
