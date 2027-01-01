/* A C caller for the original Lua library. The child has no handler during
 * fallback. The linked ldo.o owns every nonlocal save and transfer. */
#define LUA_CORE
#include "lprefix.h"
#include <setjmp.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include "lua.h"
#include "lauxlib.h"
#include "lstate.h"
#include "ldo.h"

enum mode { NORMAL, DIRECT, BASELEVEL, LOCAL, CLOSE, REPLACE };

typedef struct {
    uint32_t depth, mode, request, entered, continued, caught[4], local;
    uint32_t main_top, child_top, main_status, child_status, main_calls, child_calls;
    uint32_t main_error, child_error, closed, close_error, reset_status, reset_top;
} Sample;

typedef struct {
    lua_State *main, *child;
    Sample *sample;
} Test;

typedef struct {
    Test *test;
    unsigned level;
} Frame;

_Static_assert(sizeof(Sample) == 88 && sizeof(l_uint32) == 4, "unexpected record layout");
_Static_assert(LUA_OK == 0 && LUA_ERRRUN == 2 && LUA_ERRMEM == 4 && LUA_ERRERR == 5,
               "unexpected Lua error codes");

/* Keep both tables rooted on the main stack throughout the test. Compare
 * their identities across stacks without exposing addresses in observations. */
static unsigned identify(Test *t, lua_State *L, int index) {
    const void *p = lua_topointer(L, index);
    if (lua_istable(L, index)) {
        if (p == lua_topointer(t->main, 1)) return 1;
        if (p == lua_topointer(t->main, 2)) return 2;
    }
    if (lua_type(L, index) == LUA_TSTRING && p == G(L)->memerrmsg)
        return 3;
    _Exit(91);
}

static void transfer(Test *t, int index) {
    lua_pushvalue(t->main, index);
    lua_xmove(t->main, t->child, 1);
}

static int close_slot(lua_State *L) {
    Test *t = lua_touserdata(L, lua_upvalueindex(1));
    if (!t || t->child != L || !L->errorJmp || !t->main->errorJmp ||
        lua_gettop(L) != 2 || !lua_istable(L, 1))
        _Exit(92);
    t->sample->closed++;
    t->sample->close_error = identify(t, L, 2);
    if (t->sample->mode == REPLACE) {
        transfer(t, 2);
        return lua_error(L);
    }
    return 0;
}

static void local_throw(lua_State *L, void *data) {
    Test *t = data;
    if (L != t->child || !L->errorJmp || L->errorJmp == t->main->errorJmp)
        _Exit(93);
    L->nCcalls += 0x10001;
    luaD_throw(L, t->sample->request);
}

static void run(Frame *f);

static void body(lua_State *L, void *data) {
    Frame *f = data;
    Test *t = f->test;
    Sample *s = t->sample;
    lua_State *child = t->child;
    unsigned n = f->level;
    if (L != t->main || !L->errorJmp || child->errorJmp || s->entered & (1u << n))
        _Exit(94);
    s->entered |= 1u << n;
    L->nCcalls += 0x10001;
    if (n < s->depth) {
        Frame nested = {t, n + 1};
        run(&nested);
        s->continued |= 1u << n;
        return;
    }
    lua_pushinteger(child, -1);  /* fallback must remove this sentinel */
    if (s->mode == CLOSE || s->mode == REPLACE) {
        lua_newtable(child);
        lua_newtable(child);
        lua_pushlightuserdata(child, t);
        lua_pushcclosure(child, close_slot, 1);
        lua_setfield(child, -2, "__close");
        lua_setmetatable(child, -2);
        lua_toclose(child, -1);
    }
    transfer(t, 1);
    if (s->mode == LOCAL)
        s->local = luaD_rawrunprotected(child, local_throw, t);
    else if (s->mode == BASELEVEL)
        luaD_throwbaselevel(child, s->request);
    else if (s->mode != NORMAL)
        luaD_throw(child, s->request);
}

static void run(Frame *f) {
    lua_State *L = f->test->main;
    struct lua_longjmp *old = L->errorJmp;
    l_uint32 calls = L->nCcalls;
    TStatus status = luaD_rawrunprotected(L, body, f);
    if (old != L->errorJmp || L->nCcalls != calls)
        _Exit(95);
    f->test->sample->caught[f->level] = status;
}

/* The negative link intercepts the first fallback to a live main handler. */
_Noreturn void __wrap__longjmp(jmp_buf env, int value) {
    (void)env;
    _Exit(value == 1 ? 86 : 87);
}

static int observe(lua_State *L, Sample *s) {
    lua_State *child = lua_newthread(L);
    if (child == L || L->errorJmp || child->errorJmp || lua_gettop(L) != 3 ||
        lua_gettop(child) || mainthread(G(child)) != L)
        return 96;
    Test t = {L, child, s};
    Frame root = {&t, 0};
    child->nCcalls = 0x10003;
    run(&root);
    if (L->errorJmp || child->errorJmp || lua_tothread(L, 3) != child)
        return 97;
    s->main_top = lua_gettop(L);
    s->child_top = lua_gettop(child);
    s->main_status = lua_status(L);
    s->child_status = lua_status(child);
    s->main_calls = L->nCcalls;
    s->child_calls = child->nCcalls;
    if (s->main_top > 3)
        s->main_error = identify(&t, L, -1);
    if (s->child_top)
        s->child_error = identify(&t, child, -1);
    s->reset_status = lua_closethread(child, L);
    s->reset_top = lua_gettop(child);
    lua_settop(L, 2);
    return 0;
}

int main(void) {
    lua_State *L = luaL_newstate();
    if (!L) return 90;
    lua_newtable(L);
    lua_newtable(L);
    l_uint32 old = L->nCcalls;
    L->nCcalls = 0x20008;
    for (unsigned depth = 0; depth < 4; ++depth)
        for (unsigned mode = NORMAL; mode <= REPLACE; ++mode)
            for (unsigned error = LUA_ERRRUN; error <= LUA_ERRERR; ++error) {
                Sample sample = {.depth = depth, .mode = mode, .request = error};
                int code = observe(L, &sample);
                if (code) return code;
                if (fwrite(&sample, sizeof(sample), 1, stdout) != 1 || fflush(stdout))
                    return 98;
            }
    L->nCcalls = old;
    lua_close(L);
    return 0;
}
