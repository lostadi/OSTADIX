#define _GNU_SOURCE
#include <errno.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

typedef struct {
    char name;
    char data[16];
    off_t pos;
    int fail, reads, writes, seeks, closes;
} State;

#define EXPECT(cond) do { if (!(cond)) { printf("FAILED %d %s\n", __LINE__, #cond); return 1; } } while (0)

static ssize_t rd(void *ctx, char *out, size_t n) {
    State *s = ctx;
    s->reads++;
    ssize_t got = s->fail == 1 ? -1 : s->pos >= 9 ? 0 : 9 - s->pos;
    if (got > 0 && (size_t)got > n) got = (ssize_t)n;
    printf("%c R %lld %zu %zd\n", s->name, (long long)s->pos, n, got);
    if (got < 0) errno = EIO;
    if (got > 0) {
        memcpy(out, s->data + s->pos, (size_t)got);
        s->pos += got;
    }
    return got;
}

static ssize_t wr(void *ctx, const char *in, size_t n) {
    State *s = ctx;
    s->writes++;
    printf("%c W %lld %zu\n", s->name, (long long)s->pos, n);
    if (s->fail == 2 || s->pos > 9 || n > (size_t)(9 - s->pos)) {
        errno = ENOSPC;
        return -1;
    }
    if (n) memcpy(s->data + s->pos, in, n);
    s->pos += (off_t)n;
    return (ssize_t)n;
}

static int seek(void *ctx, off_t *off, int whence) {
    State *s = ctx;
    s->seeks++;
    off_t next = (whence == SEEK_CUR ? s->pos : whence == SEEK_END ? 9 : 0) + *off;
    printf("%c S %lld %lld %d %lld\n", s->name, (long long)s->pos,
           (long long)*off, whence, (long long)next);
    if (next < 0 || s->fail == 3) {
        errno = EINVAL;
        return -1;
    }
    *off = s->pos = next;
    return 0;
}

static int close_stream(void *ctx) {
    State *s = ctx;
    s->closes++;
    printf("%c C %d %d %d %d\n", s->name, s->reads, s->writes, s->seeks, s->closes);
    if (s->fail == 4) {
        errno = EACCES;
        return -1;
    }
    return 0;
}

static ssize_t changed(void *ctx, char *out, size_t n) {
    (void)ctx; (void)out; (void)n;
    puts("CHANGED read");
    return -1;
}

int main(int argc, char **argv) {
    static State a = {.name='A', .data="abcdefghi"};
    static State b = {.name='B', .data="123456789"};
    cookie_io_functions_t hooks = {rd, wr, seek, close_stream};
    if (argc > 1 && argv[1][0] == 'r') hooks.read = changed;
    if (argc > 1 && argv[1][0] == 'w') hooks.write = NULL;
    if (argc > 1 && argv[1][0] == 's') hooks.seek = NULL;
    if (argc > 1 && argv[1][0] == 'c') hooks.close = NULL;
    errno = 0;
    EXPECT(fopencookie(&a, "q", hooks) == NULL && errno == EINVAL);
    FILE *first = fopencookie(&a, "r+", hooks);
    FILE *second = fopencookie(&b, "r+", hooks);
    EXPECT(first && second && first != second);
    EXPECT(hooks.read && setvbuf(second, NULL, _IONBF, 0) == 0);
    hooks = (cookie_io_functions_t){0};
    FILE *empty = fopencookie(&a, "r", hooks);
    EXPECT(empty && fgetc(empty) == EOF && ferror(empty) && !feof(empty));
    EXPECT(fseeko(empty, 0, SEEK_SET) < 0 && errno == ENOTSUP);
    EXPECT(fclose(empty) == 0);
    EXPECT(!(a.closes || a.seeks || a.reads || a.writes));
    char data[16] = {0};
    EXPECT(fread(data, 1, 5, first) == 5 && !memcmp(data, "abcde", 5));
    EXPECT(a.reads == 2 && a.pos == 9 && b.pos == 0);
    EXPECT(fseeko(first, -2, SEEK_CUR) == 0 && a.pos == 3);
    EXPECT(fwrite("xy", 1, 2, first) == 2 && a.writes == 0);
    EXPECT(fflush(first) == 0 && a.writes == 2 && !strcmp(a.data, "abcxyfghi"));
    EXPECT(fseeko(first, 0, SEEK_SET) == 0);
    EXPECT(fread(data, 1, 9, first) == 9 && !memcmp(data, a.data, 9));
    EXPECT(fgetc(first) == EOF && feof(first) && !ferror(first));
    EXPECT(fclose(first) == 0 && a.closes == 1);
    EXPECT(b.pos == 0 && b.reads == 0 && b.writes == 0 && b.closes == 0);
    b.fail = 1;
    EXPECT(fgetc(second) == EOF && ferror(second) && !feof(second) && errno == EIO);
    clearerr(second);
    b.fail = 0;
    EXPECT(fgetc(second) == '1' && !ferror(second));
    EXPECT(fseeko(second, -1, SEEK_END) == 0 && b.pos == 8);
    b.fail = 2;
    EXPECT(fwrite("Z", 1, 1, second) == 0 && ferror(second) && errno == ENOSPC);
    clearerr(second);
    b.fail = 3;
    EXPECT(fseeko(second, 0, SEEK_SET) < 0 && errno == EINVAL);
    const off_t large = ((off_t)1 << 33) + 37;
    b.fail = 0;
    EXPECT(fseeko(second, large, SEEK_SET) == 0 && b.pos == large);
    EXPECT(ftello(second) == large);
    b.fail = 4;
    EXPECT(fclose(second) < 0 && b.closes == 1 && errno == EACCES);
    printf("PASS %s %s %lld\n", a.data, b.data, (long long)b.pos);
    return 0;
}
