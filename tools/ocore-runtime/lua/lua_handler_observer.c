/* Hosted test caller for the unmodified Lua library. The linked ldo.o owns
 * all handlers, buffers, save sites and restores. No observer calls setjmp. */
#define LUA_CORE
#include "lprefix.h"
#include <setjmp.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lua.h"
#include "lauxlib.h"
#include "lstate.h"
#include "ldo.h"

enum mode { NORMAL, NEAREST, OLDEST, RETHROW, RETHROW_TO_OLDEST };

typedef struct {
    uint32_t depth, mode, status, entered, returned, continued;
    uint32_t entry_depth[8], result[8];
} Sample;

typedef struct {
    lua_State *owner;
    struct lua_longjmp *prior;
    Sample *sample;
    unsigned level;
} Frame;

_Static_assert(sizeof(void *) == 8 && sizeof(TStatus) == 1 && sizeof(l_uint32) == 4,
               "unexpected caller ABI");
_Static_assert(offsetof(lua_State, errorJmp) == 88 && offsetof(lua_State, nCcalls) == 176,
               "unexpected Lua state layout");
_Static_assert(LUA_OK == 0 && LUA_ERRRUN == 2 && LUA_ERRERR == 5, "unexpected status codes");
_Static_assert(sizeof(Sample) == 88, "unexpected record padding");

/* Single-threaded test state. The RV64 cleanup observer calls this hook
 * before the restore, while the callback and its ancestors are still live.
 * Each test case independently specifies the expected destination. */
static struct lua_longjmp *entered[8];
static const Frame *active;
static int compare_nearest;

unsigned char lua_test_jump_target(const void *target) {
    if (!active || active->level >= 8)
        _Exit(105);
    unsigned n = active->level;
    const Sample *s = active->sample;
    unsigned destination = s->mode == OLDEST ||
        (s->mode == RETHROW_TO_OLDEST && n < s->depth) ? 0 : n;
    struct lua_longjmp *handler = entered[destination];
    if (!handler || active->owner->errorJmp != handler)
        _Exit(106);
    /* The checked Lua source layout has one pointer before the environment
     * and a volatile status byte immediately after it. The negative control
     * deliberately compares against the nearest record on a rewind. */
    struct lua_longjmp *expected = compare_nearest ? entered[n] : handler;
    if ((uintptr_t)target != (uintptr_t)expected + sizeof(handler))
        _Exit(107);
    const volatile unsigned char *bytes = (const volatile unsigned char *)handler;
    if (bytes[sizeof(handler) + sizeof(jmp_buf)] != s->status)
        _Exit(108);
    return (unsigned char)('0' + destination);
}

static TStatus run(Frame *f);

static void body(lua_State *L, void *data) {
    Frame *f = data;
    Sample *s = f->sample;
    unsigned n = f->level;
    struct lua_longjmp *handler = L->errorJmp, *previous;
    if (n >= 8 || f->owner != L || !handler || f->prior == handler || (s->entered & (1u << n)))
        _Exit(91);
    /* The pinned ldo.c begins its private lua_longjmp with this pointer.
     * Copy the representation while live, without redeclaring its type. */
    const size_t width = sizeof(previous);
    memcpy(&previous, handler, width);
    if (previous != f->prior)
        _Exit(92);
    if (entered[n])
        _Exit(97);
    for (unsigned i = 0; i < n; ++i)
        if (!entered[i] || entered[i] == handler)
            _Exit(97);
    entered[n] = handler;
    active = f;
    s->entered |= 1u << n;
    s->entry_depth[n] = L->nCcalls;
    L->nCcalls += 0x10001;  /* disturb both halves before nesting or throwing */
    if (n < s->depth) {
        Frame child = {L, handler, s, n + 1};
        TStatus t = run(&child);
        active = f;
        s->continued |= 1u << n;
        if (t && s->mode == RETHROW)
            luaD_throw(L, t);
        if (t && s->mode == RETHROW_TO_OLDEST)
            luaD_throwbaselevel(L, t);
    } else {
        if (s->mode == OLDEST)
            luaD_throwbaselevel(L, s->status);
        if (s->mode != NORMAL)
            luaD_throw(L, s->status);
    }
}

static TStatus run(Frame *f) {
    l_uint32 old = f->owner->nCcalls;
    if (f->owner->errorJmp != f->prior)
        _Exit(93);
    TStatus t = luaD_rawrunprotected(f->owner, body, f);
    /* A rewind can skip every inner run. Invalidate all such entries
     * without inspecting pointers to records whose lifetime has ended. */
    active = NULL;
    for (unsigned i = f->level; i < 8; ++i)
        entered[i] = NULL;
    if (f->owner->errorJmp != f->prior)
        _Exit(94);
    if (f->owner->nCcalls != old)
        _Exit(95);
    f->sample->returned |= 1u << f->level;
    f->sample->result[f->level] = t;
    return t;
}

/* Only the --wrap=_longjmp link should enter this function. */
_Noreturn void __wrap__longjmp(jmp_buf env, int value) {
    (void)env;
    _Exit(value == 1 ? 86 : 87);
}

int main(int argc, char **argv) {
    compare_nearest = argc == 2 && strcmp(argv[1], "--compare-nearest") == 0;
    if (argc != 1 && !compare_nearest)
        return 98;
    lua_State *L = luaL_newstate();
    if (!L || L->errorJmp)
        return 90;
    l_uint32 old = L->nCcalls;
    for (unsigned depth = 0; depth < 8; ++depth)
        for (unsigned mode = NORMAL; mode <= RETHROW_TO_OLDEST; ++mode)
            for (unsigned status = LUA_ERRRUN; status <= LUA_ERRERR; ++status) {
                Sample sample = {.depth = depth, .mode = mode, .status = status};
                Frame root = {L, NULL, &sample, 0};
                L->nCcalls = 0x20008;
                run(&root);
                if (fwrite(&sample, sizeof(sample), 1, stdout) != 1 || fflush(stdout))
                    return 96;
            }
    L->nCcalls = old;
    lua_close(L);
    return 0;
}
