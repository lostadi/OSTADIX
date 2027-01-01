/* Hosted oracle harness only. All matching is performed by the linked unit. */
#define _GNU_SOURCE
#include <errno.h>
#include <fnmatch.h>
#include <locale.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

_Static_assert(sizeof(int) == 4 && FNM_NOMATCH == 1 && FNM_PATHNAME == 1 &&
    FNM_NOESCAPE == 2 && FNM_PERIOD == 4 && FNM_LEADING_DIR == 8 &&
    FNM_CASEFOLD == 16 && EILSEQ == 84, "unexpected musl constants");

struct sample {
    uint32_t flags;
    char pattern[516], text[516];
    int results[2][2];
};
static struct sample *samples;
static uint32_t count;
static locale_t locales[2];
static int force_c;

static void *check(void *arg)
{
    int n = (intptr_t)arg;
    int index = force_c ? 0 : n;
    if (!uselocale(locales[index]) || MB_CUR_MAX != (index ? 4 : 1)) _Exit(20);
    for (size_t i = 0; i < count; i++) {
        struct sample *s = &samples[i];
        char pat[sizeof s->pattern], text[sizeof s->text];
        memcpy(pat, s->pattern, sizeof pat);
        memcpy(text, s->text, sizeof text);
        errno = 4711;
        int result = fnmatch(pat, text, s->flags);
        int error = errno;
        if (memcmp(pat, s->pattern, sizeof pat) || memcmp(text, s->text, sizeof text))
            _Exit(21);
        if (uselocale(0) != locales[index] || (result != 0 && result != FNM_NOMATCH))
            _Exit(22);
        s->results[n][0] = result;
        s->results[n][1] = error;
    }
    return NULL;
}

int main(int argc, char **argv)
{
    force_c = argc == 2 && !strcmp(argv[1], "--force-c");
    if (argc > 1 && !force_c) return 9;
    if (fread(&count, 4, 1, stdin) != 1 || !count || count > 65536) return 10;
    samples = calloc(count, sizeof *samples);
    if (!samples) return 11;
    for (size_t i = 0; i < count; i++) {
        struct sample *s = &samples[i];
        uint16_t len[2];
        if (fread(len, sizeof len, 1, stdin) != 1 || fread(&s->flags, 4, 1, stdin) != 1 ||
            len[0] > 512 || len[1] > 512 || s->flags > 31) return 12;
        if (fread(s->pattern, 1, len[0], stdin) != len[0] ||
            fread(s->text, 1, len[1], stdin) != len[1]) return 13;
    }
    if (fgetc(stdin) != EOF || ferror(stdin)) return 14;

    locales[0] = newlocale(LC_ALL_MASK, "C", NULL);
    locales[1] = newlocale(LC_ALL_MASK, "C.UTF-8", NULL);
    if (!locales[0] || !locales[1] || locales[0] == locales[1]) return 15;
    pthread_t other;
    if (pthread_create(&other, NULL, check, (void *)1)) return 16;
    check(NULL);
    if (pthread_join(other, NULL)) return 17;
    for (size_t i = 0; i < count; i++)
        if (fwrite(samples[i].results, sizeof samples[i].results, 1, stdout) != 1) return 18;
    return fflush(stdout) ? 19 : 0;
}
