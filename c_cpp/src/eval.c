#include "eval.h"

#include <ctype.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>
#include <stdbool.h>
#include <limits.h>
#include <math.h>

#include "value.h"
#include "parser.h"
#include "backends.h"
#include "process.h"
#include "scheduler.h"
#include "nix_ops.h"

/* ── Local StringBuilder (mirrors one in value.c) ──────────────────────── */
typedef struct {
    char *buf;
    size_t len;
    size_t cap;
} SB;

static bool sb_init(SB *sb) {
    sb->buf = (char *)malloc(64);
    if (!sb->buf) return false;
    sb->buf[0] = 0;
    sb->len = 0;
    sb->cap = 64;
    return true;
}
static bool sb_reserve(SB *sb, size_t extra) {
    size_t need = sb->len + extra + 1;
    if (need <= sb->cap) return true;
    size_t nc = sb->cap ? sb->cap : 64;
    while (nc < need) nc *= 2;
    char *nb = (char *)realloc(sb->buf, nc);
    if (!nb) return false;
    sb->buf = nb;
    sb->cap = nc;
    return true;
}
static bool sb_append(SB *sb, const char *s) {
    if (!s) return true;
    size_t n = strlen(s);
    if (!sb_reserve(sb, n)) return false;
    memcpy(sb->buf + sb->len, s, n);
    sb->len += n;
    sb->buf[sb->len] = 0;
    return true;
}
static bool sb_append_c(SB *sb, char c) {
    if (!sb_reserve(sb, 1)) return false;
    sb->buf[sb->len++] = c;
    sb->buf[sb->len] = 0;
    return true;
}
static char *sb_take(SB *sb) {
    char *r = sb->buf;
    sb->buf = NULL;
    sb->len = sb->cap = 0;
    return r;
}

/* ── small utils ───────────────────────────────────────────────────────── */
static bool whitespace_only(const char *t) {
    if (!t) return true;
    for (const unsigned char *p = (const unsigned char *)t; *p; ++p) {
        if (!isspace(*p)) return false;
    }
    return true;
}

static char *dup_cstr(const char *s) {
    if (!s) return NULL;
    size_t n = strlen(s);
    char *c = (char *)malloc(n + 1);
    if (c) memcpy(c, s, n + 1);
    return c;
}

static bool is_inline_representation(const char *lang) {
    if (!lang) return false;
    /* Cache-safety contract for generic {lazy}, mirroring the Rust
     * BackendRegistry: only deterministic inline representation handlers.
     * The intrinsic nix_expr has its own capture path.
     * Unrestricted shim backends (nix, sql, haskell, ...) are impure:
     * they can observe external state the {lazy} fingerprint does not
     * capture. Use {defer} for them. */
    const char *pures[] = {"html","markdown","md","latex","tex","text","plain", NULL};
    for (int i=0; pures[i]; ++i) if (strcmp(lang, pures[i])==0) return true;
    return false;
}

typedef struct {
    bool lazy;
    bool defer;
} BlockOptions;

static char *trim_in_place(char *s) {
    while (*s && isspace((unsigned char)*s)) s++;
    char *end = s + strlen(s);
    while (end > s && isspace((unsigned char)end[-1])) *--end = '\0';
    return s;
}

static bool valid_binding_name(const char *name) {
    const char *letters = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz_";
    if (!*name || !strchr(letters, *name)) return false;
    for (++name; *name; ++name) {
        if (!strchr(letters, *name) && !(*name >= '0' && *name <= '9')) return false;
    }
    return true;
}

static bool structural_backend(const char *lang) {
    return strcmp(lang, "quote") == 0 || strcmp(lang, "O") == 0 || strcmp(lang, "o") == 0;
}

static bool parse_block_options(const char *attr, const char *lang, BlockOptions *out) {
    /* Check permission names and duplicates only. No authority is granted here. */
    static const char *const permissions[] = {"fs_read", "fs_write", "network", "process"};
    bool seen[sizeof(permissions) / sizeof(permissions[0])] = {false};
    bool has_binding = false;
    out->lazy = false;
    out->defer = false;
    if (!attr) return true;
    if (structural_backend(lang)) {
        fprintf(stderr, "attributes are not valid on the structural `%s` backend\n", lang);
        return false;
    }

    char *copy = dup_cstr(attr);
    if (!copy) return false;
    char *next = copy;
    while (next) {
        char *entry = next;
        next = strchr(entry, ',');
        if (next) *next++ = '\0';
        entry = trim_in_place(entry);
        if (strcmp(entry, "lazy") == 0 || strcmp(entry, "defer") == 0) {
            if (out->lazy || out->defer) {
                fprintf(stderr, "a block can specify lazy or defer only once\n");
                goto invalid;
            }
            out->lazy = strcmp(entry, "lazy") == 0;
            out->defer = !out->lazy;
        } else if (strncmp(entry, "cap=", 4) == 0) {
            if (has_binding || !valid_binding_name(entry + 4)) {
                fprintf(stderr, "expected a single cap=identifier binding on %s^\n", lang);
                goto invalid;
            }
            has_binding = true;
        } else {
            size_t i = 0;
            while (i < sizeof(seen) / sizeof(seen[0]) && strcmp(permissions[i], entry) != 0) ++i;
            if (i == sizeof(seen) / sizeof(seen[0])) {
                fprintf(stderr,
                        "unknown block attribute {%s} on %s^. Known attributes: lazy, defer, cap=name, fs_read, fs_write, network, process\n",
                        entry, lang);
                goto invalid;
            }
            if (seen[i]) {
                fprintf(stderr, "duplicate block attribute {%s} on %s^\n", entry, lang);
                goto invalid;
            }
            seen[i] = true;
        }
    }
    free(copy);
    return true;

invalid:
    free(copy);
    return false;
}

/* ── render helpers (C ports of render_python/html etc) ────────────────── */
static char *json_quote(const char *s) {
    if (!s) return strdup("\"\"");
    SB sb; if (!sb_init(&sb)) return strdup("\"\"");
    sb_append_c(&sb, '"');
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p) {
        if (*p == '"' || *p == '\\') { sb_append_c(&sb, '\\'); sb_append_c(&sb, (char)*p); }
        else if (*p < 0x20) { char b[8]; snprintf(b,8,"\\u%04x", *p); sb_append(&sb, b); }
        else sb_append_c(&sb, (char)*p);
    }
    sb_append_c(&sb, '"');
    return sb_take(&sb);
}

static char *render_python(OValue *v) {
    if (!v) return strdup("None");
    switch (v->tag) {
        case OVAL_NULL: return strdup("None");
        case OVAL_BOOL: return strdup(v->data.bool_val ? "True" : "False");
        case OVAL_INT: { char b[32]; snprintf(b,32,"%lld", (long long)v->data.int_val); return strdup(b); }
        case OVAL_FLOAT: { char b[64]; snprintf(b,64,"%.17g", v->data.float_val); return strdup(b); }
        case OVAL_STR: case OVAL_SYSTEM: {
            char *q = json_quote(v->data.str_val ? v->data.str_val : "");
            /* python str */
            SB sb; sb_init(&sb); sb_append(&sb, q); free(q); return sb_take(&sb);
        }
        case OVAL_HTML: {
            /* Preserve the trusted-HTML type across the splice (matches the
               Rust runtime's render_python; the shim defines OHtml). */
            char *q = json_quote(v->data.str_val ? v->data.str_val : "");
            SB sb; sb_init(&sb); sb_append(&sb, "OHtml("); sb_append(&sb, q);
            sb_append(&sb, ")"); free(q); return sb_take(&sb);
        }
        case OVAL_STORE_PATH: {
            char *q = json_quote(v->data.str_val ? v->data.str_val : "");
            SB sb; sb_init(&sb); sb_append(&sb, "OStorePath("); sb_append(&sb, q);
            sb_append(&sb, ")"); free(q); return sb_take(&sb);
        }
        case OVAL_LIST: {
            SB sb; sb_init(&sb); sb_append(&sb, "[");
            for (size_t i=0; i < v->data.list.len; ++i) {
                if (i) sb_append(&sb, ", ");
                char *r = render_python(v->data.list.items[i]);
                sb_append(&sb, r); free(r);
            }
            sb_append(&sb, "]");
            return sb_take(&sb);
        }
        case OVAL_MAP: {
            SB sb; sb_init(&sb); sb_append(&sb, "{");
            /* iterate buckets simply */
            OValueMap *m = v->data.map;
            bool first = true;
            for (size_t b=0; b < m->bucket_count; ++b) {
                for (OMapEntry *e = m->buckets[b]; e; e = e->next) {
                    if (!first) sb_append(&sb, ", ");
                    first = false;
                    char *k = json_quote(e->key ? e->key : "");
                    sb_append(&sb, k); free(k);
                    sb_append(&sb, ": ");
                    char *rv = render_python(e->value);
                    sb_append(&sb, rv); free(rv);
                }
            }
            sb_append(&sb, "}");
            return sb_take(&sb);
        }
        case OVAL_BLOB: {
            SB sb; sb_init(&sb);
            char *data=json_quote(v->data.blob.data ? v->data.blob.data : "");
            char *mime=json_quote(v->data.blob.mime ? v->data.blob.mime : "");
            sb_append(&sb, "OBlob(data=base64.b64decode("); sb_append(&sb,data);
            sb_append(&sb, "), mime="); sb_append(&sb,mime); sb_append(&sb,")");
            free(data);free(mime);
            return sb_take(&sb);
        }
        case OVAL_EXPR: {
            SB sb; sb_init(&sb);
            sb_append(&sb, "OExprValue(");
            char *q = json_quote(v->data.str_val ? v->data.str_val : "");
            sb_append(&sb, q); free(q);
            sb_append(&sb, ")");
            return sb_take(&sb);
        }
        case OVAL_NIX_EXPR: {
            SB sb; sb_init(&sb); sb_append(&sb, "ONixExpr('");
            sb_append(&sb, v->data.nix_expr.body ? v->data.nix_expr.body : "");
            sb_append(&sb, "')");
            return sb_take(&sb);
        }
        case OVAL_DERIVATION: {
            SB sb; sb_init(&sb); sb_append(&sb, "ODerivation('");
            sb_append(&sb, v->data.derivation.drv_path ? v->data.derivation.drv_path : "");
            sb_append(&sb, "')");
            return sb_take(&sb);
        }
        case OVAL_REQUEST: case OVAL_THUNK: {
            return strdup("ORequest(...)");
        }
        default: return strdup("OValue(...)");
    }
}

static char *html_escape_c(const char *s) {
    if (!s) return strdup("");
    SB sb; sb_init(&sb);
    for (const unsigned char *p=(const unsigned char*)s; *p; ++p) {
        if (*p=='&') sb_append(&sb, "&amp;");
        else if (*p=='<') sb_append(&sb, "&lt;");
        else if (*p=='>') sb_append(&sb, "&gt;");
        else if (*p=='"') sb_append(&sb, "&quot;");
        else sb_append_c(&sb, (char)*p);
    }
    return sb_take(&sb);
}

static char *render_html(OValue *v) {
    if (!v) return strdup("");
    switch (v->tag) {
        case OVAL_STR:
            /* Untrusted text — escape. Trusted raw HTML must be OVAL_HTML. */
            return html_escape_c(v->data.str_val ? v->data.str_val : "");
        case OVAL_HTML: case OVAL_STORE_PATH:
            return strdup(v->data.str_val ? v->data.str_val : "");
        case OVAL_BLOB: {
            const char *d = v->data.blob.data ? v->data.blob.data : "";
            const char *m = v->data.blob.mime ? v->data.blob.mime : "application/octet-stream";
            SB sb; sb_init(&sb);
            if (strncmp(m, "image/", 6)==0) {
                sb_append(&sb, "<img src=\"data:"); sb_append(&sb, m);
                sb_append(&sb, ";base64,"); sb_append(&sb, d); sb_append(&sb, "\" />");
            } else {
                sb_append(&sb, "<pre data-mime=\""); sb_append(&sb, m); sb_append(&sb, "\">");
                sb_append(&sb, d); sb_append(&sb, "</pre>");
            }
            return sb_take(&sb);
        }
        case OVAL_LIST: {
            SB sb; sb_init(&sb); sb_append(&sb, "<ul>");
            for (size_t i=0; i<v->data.list.len; ++i) {
                sb_append(&sb, "<li>");
                char *c = render_html(v->data.list.items[i]); sb_append(&sb, c); free(c);
                sb_append(&sb, "</li>");
            }
            sb_append(&sb, "</ul>");
            return sb_take(&sb);
        }
        case OVAL_MAP: {
            SB sb; sb_init(&sb); sb_append(&sb, "<div class=\"o-map\">");
            OValueMap *m = v->data.map;
            for (size_t b=0; b<m->bucket_count; ++b) for (OMapEntry *e=m->buckets[b]; e; e=e->next) {
                sb_append(&sb, "<div data-o-key=\"");
                char *ek = html_escape_c(e->key ? e->key : ""); sb_append(&sb, ek); free(ek);
                sb_append(&sb, "\">");
                char *rv = render_html(e->value); sb_append(&sb, rv); free(rv);
                sb_append(&sb, "</div>");
            }
            sb_append(&sb, "</div>");
            return sb_take(&sb);
        }
        default: {
            char *r = oval_splice_repr(v);
            char *h = html_escape_c(r ? r : "");
            free(r);
            return h;
        }
    }
}

static char *render_markdown_or_text(OValue *v) {
    if (!v) return strdup("");
    if (v->tag == OVAL_STR || v->tag == OVAL_HTML) return strdup(v->data.str_val ? v->data.str_val : "");
    char *r = oval_splice_repr(v);
    return r ? r : strdup("");
}

static char *render_latex(OValue *v) { return render_markdown_or_text(v); }

static char *nix_quote(const char *text) {
    SB sb;sb_init(&sb);sb_append_c(&sb,'"');
    for(const char *p=text ? text : "";*p;p++) {
        if(*p=='"' || *p=='\\' || (*p=='$' && p[1]=='{')) sb_append_c(&sb,'\\');
        if(*p=='\n') sb_append(&sb,"\\n");
        else if(*p=='\r') sb_append(&sb,"\\r");
        else if(*p=='\t') sb_append(&sb,"\\t");
        else sb_append_c(&sb,*p);
    }
    sb_append_c(&sb,'"');return sb_take(&sb);
}

static char *render_nix(OValue *v) {
    if(!v || v->tag==OVAL_NULL) return strdup("null");
    if(v->tag==OVAL_BOOL || v->tag==OVAL_INT || (v->tag==OVAL_FLOAT && isfinite(v->data.float_val))) return oval_splice_repr(v);
    SB sb;sb_init(&sb);
    if(v->tag==OVAL_NIX_EXPR) {
        sb_append(&sb,"(");sb_append(&sb,v->data.nix_expr.body);sb_append(&sb,")");return sb_take(&sb);
    }
    if(v->tag==OVAL_LIST) {
        sb_append(&sb,"[ ");for(size_t i=0;i<v->data.list.len;i++) {char *s=render_nix(v->data.list.items[i]);sb_append(&sb,"(");sb_append(&sb,s);sb_append(&sb,") ");free(s);}sb_append(&sb,"]");return sb_take(&sb);
    }
    if(v->tag==OVAL_MAP) {
        sb_append(&sb,"{ ");OValueMap *map=v->data.map;
        for(size_t i=0;i<map->bucket_count;i++) {
            for(OMapEntry *e=map->buckets[i];e;e=e->next) {
                char *k=nix_quote(e->key),*s=render_nix(e->value);
                sb_append(&sb,k);sb_append(&sb," = ");sb_append(&sb,s);sb_append(&sb,"; ");free(k);free(s);
            }
        }
        sb_append(&sb,"}");return sb_take(&sb);
    }
    free(sb.buf);char *text=oval_splice_repr(v);char *result=nix_quote(text);free(text);return result;
}

static char *render_sql(OValue *v) {
    if(!v || v->tag==OVAL_NULL) return strdup("NULL");
    if(v->tag==OVAL_BOOL) return strdup(v->data.bool_val ? "1" : "0");
    if(v->tag==OVAL_INT || (v->tag==OVAL_FLOAT && isfinite(v->data.float_val))) return oval_splice_repr(v);
    char *text=oval_splice_repr(v);SB sb;sb_init(&sb);
    if(text && strchr(text,'\r')) {
        sb_append(&sb,"CAST(X'");for(const unsigned char *p=(unsigned char *)text;*p;p++) {char b[3];snprintf(b,sizeof(b),"%02x",*p);sb_append(&sb,b);}sb_append(&sb,"' AS TEXT)");
    } else {
        sb_append_c(&sb,'\'');for(const char *p=text ? text : "";*p;p++) {sb_append_c(&sb,*p);if(*p=='\'') sb_append_c(&sb,'\'');}sb_append_c(&sb,'\'');
    }
    free(text);return sb_take(&sb);
}

static char *render_shell(OValue *v) {
    char *text=oval_splice_repr(v);SB sb;sb_init(&sb);sb_append_c(&sb,'\'');
    for(const char *p=text ? text : "";*p;p++) {if(*p=='\'') sb_append(&sb,"'\\''");else sb_append_c(&sb,*p);}
    sb_append_c(&sb,'\'');free(text);return sb_take(&sb);
}

static char *render_javascript(OValue *v) {
    if(!v || v->tag==OVAL_NULL) return strdup("null");
    if(v->tag==OVAL_BOOL || v->tag==OVAL_INT || (v->tag==OVAL_FLOAT && isfinite(v->data.float_val))) return oval_splice_repr(v);
    SB sb;sb_init(&sb);
    if(v->tag==OVAL_LIST) {
        sb_append(&sb,"[");for(size_t i=0;i<v->data.list.len;i++) {char *s=render_javascript(v->data.list.items[i]);if(i)sb_append(&sb,",");sb_append(&sb,s);free(s);}sb_append(&sb,"]");return sb_take(&sb);
    }
    if(v->tag==OVAL_MAP) {
        sb_append(&sb,"({");OValueMap *map=v->data.map;bool first=true;
        for(size_t i=0;i<map->bucket_count;i++) {
            for(OMapEntry *e=map->buckets[i];e;e=e->next) {
                char *k=json_quote(e->key),*s=render_javascript(e->value);
                if(!first)sb_append(&sb,",");
                first=false;sb_append(&sb,"[");sb_append(&sb,k);sb_append(&sb,"]:");sb_append(&sb,s);free(k);free(s);
            }
        }
        sb_append(&sb,"})");return sb_take(&sb);
    }
    free(sb.buf);char *text=oval_splice_repr(v);char *result=json_quote(text ? text : "");free(text);return result;
}

char *olang_render_child(const char *lang, OValue *val) {
    if (!lang) return oval_splice_repr(val);
    if (strcmp(lang, "python") == 0 || strcmp(lang, "py") == 0) return render_python(val);
    if (strcmp(lang, "html") == 0) return render_html(val);
    if (strcmp(lang, "markdown") == 0 || strcmp(lang, "md") == 0) return render_markdown_or_text(val);
    if (strcmp(lang, "latex") == 0 || strcmp(lang, "tex") == 0) return render_latex(val);
    if (strcmp(lang, "text") == 0 || strcmp(lang, "plain") == 0) return render_markdown_or_text(val);
    if (!strcmp(lang,"nix") || !strcmp(lang,"nix_expr") || !strcmp(lang,"nix_store") || !strcmp(lang,"nixos_test")) return render_nix(val);
    if (!strcmp(lang,"sql")) return render_sql(val);
    if (!strcmp(lang,"bash") || !strcmp(lang,"shell")) return render_shell(val);
    if (!strcmp(lang,"javascript") || !strcmp(lang,"typescript")) return render_javascript(val);
    fprintf(stderr,"foreign backend `%s` has no declared literal renderer\n",lang);
    return NULL;
}

/* ── Evaluator struct ──────────────────────────────────────────────────── */
typedef struct ScopeEntry {
    char *name;
    OValue *val;
    struct ScopeEntry *next;
} ScopeEntry;

struct OEvaluator {
    OProcessRegistry *registry;
    char *shim_dir;
    StringSet *registered; /* owned copy */
    OPolicy policy;
    OAutonomousScheduler *scheduler;
    OValue **autonomous_buffer;
    size_t ab_len, ab_cap;
    /* Innermost bindings precede their enclosing lexical scope. */
    ScopeEntry *scope_head;
    bool had_error;
    size_t evaluation_depth;
};

static void scope_restore(OEvaluator *ev, ScopeEntry *enclosing) {
    ScopeEntry *e = ev->scope_head;
    ev->scope_head = enclosing;
    while (e != enclosing) {
        ScopeEntry *n = e->next;
        free(e->name);
        oval_release(e->val);
        free(e);
        e = n;
    }
}

static void eval_release_scope(OEvaluator *ev) {
    scope_restore(ev, NULL);
}

OEvaluator *olang_evaluator_new(const char *shim_dir) {
    OEvaluator *ev = (OEvaluator *)calloc(1, sizeof(*ev));
    if (!ev) return NULL;
    ev->registry = olang_process_registry_new();
    ev->shim_dir = strdup(shim_dir ? shim_dir : "backends");
    ev->policy = POLICY_EAGER;
    ev->scheduler = olang_autonomous_scheduler_new();
    if (!ev->registry || !ev->shim_dir || !ev->scheduler) {
        olang_process_registry_free(ev->registry);
        free(ev->shim_dir);
        olang_autonomous_scheduler_free(ev->scheduler);
        free(ev);
        return NULL;
    }
    /* registered filled later */
    return ev;
}

bool olang_evaluator_had_error(const OEvaluator *ev) {
    return ev && ev->had_error;
}

void olang_evaluator_free(OEvaluator *ev) {
    if (!ev) return;
    olang_process_registry_free(ev->registry);
    free(ev->shim_dir);
    if (ev->registered) string_set_free(ev->registered);
    olang_autonomous_scheduler_free(ev->scheduler);
    for (size_t i=0; i<ev->ab_len; ++i) oval_release(ev->autonomous_buffer[i]);
    free(ev->autonomous_buffer);
    eval_release_scope(ev);
    free(ev);
}

bool olang_evaluator_set_registered(OEvaluator *ev, const StringSet *backends) {
    if (!ev) return false;
    StringSet *registered = backends ? string_set_new() : olang_default_backends();
    if (!registered) return false;
    if (backends) {
        for (size_t i=0; i<backends->len; ++i) {
            string_set_add(registered, backends->items[i]);
            if (!string_set_contains(registered, backends->items[i])) {
                string_set_free(registered);
                return false;
            }
        }
    }
    if (ev->registered) string_set_free(ev->registered);
    ev->registered = registered;
    return true;
}

char *olang_find_shim(OEvaluator *ev, const char *lang) {
    if (!ev || !lang) return NULL;
    /* For MVP use direct guess under shim_dir */
    SB p; sb_init(&p);
    sb_append(&p, ev->shim_dir); sb_append_c(&p, '/'); sb_append(&p, lang); sb_append(&p, "_shim.py");
    /* existence check omitted for speed; return the py guess */
    char *res = sb_take(&p);
    /* caller frees */
    return res;
}

/* scope helpers for lexical lets + $var (very small N) */
static OValue *scope_lookup(OEvaluator *ev, const char *name) {
    for (ScopeEntry *e = ev->scope_head; e; e = e->next) {
        if (strcmp(e->name, name) == 0) return oval_retain(e->val);
    }
    return NULL;
}
static bool scope_bind(OEvaluator *ev, const char *name, OValue *val) {
    if (!ev || !name) return false;
    ScopeEntry *e = (ScopeEntry *)calloc(1, sizeof(*e));
    if (!e) return false;
    e->name = strdup(name);
    if (!e->name) {
        free(e);
        return false;
    }
    e->val = oval_retain(val);
    e->next = ev->scope_head;
    ev->scope_head = e;
    return true;
}

/* ── core eval ─────────────────────────────────────────────────────────── */

static OValue *eval_node(OEvaluator *ev, ONode *node, bool *err);
static OValue *force_block(OEvaluator *ev, const OValue *req, bool *err);

static OValue *eval_call(OEvaluator *ev, const char *fn, ONode **args, size_t nargs, bool *err) {
    if (!fn) { *err = true; return NULL; }
    if (!strcmp(fn,"code")) {
        if(nargs!=1 || !args[0] || args[0]->tag!=ONODE_VAR_REF) { *err=true; return NULL; }
        OValue *value=eval_node(ev,args[0],err);
        if(!value) { fprintf(stderr,"undefined O variable in explicit code splice\n");*err=true; }
        return value;
    }
    if (strcmp(fn, "now") == 0) {
        if (nargs != 1) { *err=true; return NULL; }
        OValue *r = eval_node(ev, args[0], err);
        if (!*err && !oval_is_request(r)) {
            fprintf(stderr, "now(req) expected a Request, got %s\n", r ? oval_type_name(r) : "an undefined variable");
            *err = true;
        }
        if (*err) { oval_release(r); return NULL; }
        OValue *out = r->data.request.kind.tag == REQ_EVAL ? force_block(ev, r, err)
                                                           : olang_scheduler_execute(ev->scheduler, r);
        oval_release(r);
        return out;
    }
    if (strcmp(fn, "lazy") == 0) {
        if (nargs != 1) { *err=true; return NULL; }
        OPolicy old = ev->policy;
        ev->policy = POLICY_LAZY;
        OValue *v = eval_node(ev, args[0], err);
        ev->policy = old;
        return v;
    }
    if (strcmp(fn, "autonomous") == 0) {
        if (nargs != 1) { *err=true; return NULL; }
        OPolicy old = ev->policy;
        ev->policy = POLICY_AUTONOMOUS;
        OValue *v = eval_node(ev, args[0], err);
        ev->policy = old;
        /* flush buffer serial */
        for (size_t i=0; i<ev->ab_len; ++i) {
            OValue *f = olang_scheduler_execute(ev->scheduler, ev->autonomous_buffer[i]);
            oval_release(f);
            oval_release(ev->autonomous_buffer[i]);
        }
        ev->ab_len = 0;
        return v;
    }
    if (strcmp(fn, "instantiate") == 0) {
        if (nargs != 1) { *err=true; return NULL; }
        OValue *a = eval_node(ev, args[0], err);
        if (*err) { oval_release(a); return NULL; }
        OValue *req = oval_request((RequestKind){REQ_INSTANTIATE, NULL, 0, false, NULL, false}, a);
        oval_release(a);
        OValue *out = olang_scheduler_execute(ev->scheduler, req);
        oval_release(req);
        return out;
    }
    if (strcmp(fn, "realise") == 0) {
        if (nargs != 1) { *err=true; return NULL; }
        OValue *a = eval_node(ev, args[0], err);
        if (*err) { oval_release(a); return NULL; }
        OValue *req = oval_request((RequestKind){REQ_REALISE, NULL, 0, false, NULL, false}, a);
        oval_release(a);
        OValue *out = olang_scheduler_execute(ev->scheduler, req);
        oval_release(req);
        return out;
    }
    if (strcmp(fn, "activate") == 0 || strcmp(fn, "dry_activate") == 0) {
        if (nargs < 1 || nargs > 2) { *err=true; return NULL; }
        OValue *a0 = eval_node(ev, args[0], err);
        if (*err) { oval_release(a0); return NULL; }
        const char *prof = "/nix/var/nix/profiles/system";
        if (nargs == 2) {
            OValue *a1 = eval_node(ev, args[1], err);
            if (!*err && a1 && (a1->tag == OVAL_STR || a1->tag == OVAL_SYSTEM) && a1->data.str_val)
                prof = a1->data.str_val;
            oval_release(a1);
        }
        bool dry_run = strcmp(fn, "dry_activate") == 0;
        OValue *req = oval_request((RequestKind){REQ_ACTIVATE, NULL, 0, false, dup_cstr(prof), dry_run}, a0);
        oval_release(a0);
        OValue *out = olang_scheduler_execute(ev->scheduler, req);
        oval_release(req);
        return out;
    }
    if (strcmp(fn, "current_system") == 0) {
        return olang_current_system();
    }
    fprintf(stderr, "unknown builtin: %s(...)\n", fn);
    *err = true;
    return NULL;
}

static OValue *eval_typed_expr(OEvaluator *ev, const char *lang, uint32_t env_id,
                               const char *attr, ONode **body, size_t body_len, bool *err);

/* Only for is_inline_representation(). Allocation failure is an evaluation
 * error, never a reason to invoke a language shim. */
static OValue *inline_result(const char *lang, const char *source, bool *err) {
    OValue *result = strcmp(lang, "html") == 0 ? oval_html(source) : oval_str(source);
    if (!result) *err = true;
    return result;
}

/* Run source in a language's shim, using the full loop (supports O.eval reentrancy for python). */
static OValue *run_shim(OEvaluator *ev, const char *lang, uint32_t env_id,
                        const char *source, OValueMap *bindings, bool *err) {
    uint32_t runtime_env_id = olang_env_is_fresh(env_id) ? OLANG_ENV_EPHEMERAL : env_id;
    char *shim = olang_find_shim(ev, lang);
    olang_process_registry_send_exec(ev->registry, lang, runtime_env_id, source, bindings, shim ? shim : "backends/python_shim.py");
    OValue *result = NULL;
    while (1) {
        OExecStep step = olang_process_registry_recv_exec_step(ev->registry, lang, runtime_env_id);
        if (step.kind == EXEC_STEP_DONE) {
            result = step.value;
            step.value = NULL;
            if (!result) *err = true;
            oexec_step_free(&step);
            break;
        }
        /* EVAL_REQUEST: re-enter */
        OValue *inner = olang_eval_source(ev, step.src ? step.src : "");
        if (olang_evaluator_had_error(ev)) {
            *err = true;
            oval_release(inner);
            oexec_step_free(&step);
            break;
        }
        olang_process_registry_send_eval_result(ev->registry, lang, runtime_env_id, inner);
        oval_release(inner);
        oexec_step_free(&step);
    }
    free(shim);
    if (olang_env_is_fresh(env_id)) {
        olang_process_registry_cleanup_env(ev->registry, lang, runtime_env_id);
    }
    return result ? result : oval_null();
}

/* Run a block that {lazy} or {defer} captured. The values it uses are already
 * written into its source, so it gets no bindings. */
static OValue *force_block(OEvaluator *ev, const OValue *req, bool *err) {
    const RequestKind *kind = &req->data.request.kind;
    const OValue *thunk = req->data.request.source;
    if (!kind->lang || !oval_is_thunk(thunk)) {
        fprintf(stderr, "a deferred block must carry its language and captured source\n");
        *err = true;
        return NULL;
    }
    /* Wire requests bypass source capture. Neither structural blocks nor
     * intrinsic Nix expressions can be executed as generic Eval requests. */
    if (structural_backend(kind->lang) || strcmp(kind->lang, "nix_expr") == 0) {
        fprintf(stderr, "backend `%s` cannot execute an Eval request\n", kind->lang);
        *err = true;
        return NULL;
    }
    const char *source = thunk->data.nix_expr.body ? thunk->data.nix_expr.body : "";
    if (is_inline_representation(kind->lang)) return inline_result(kind->lang, source, err);
    if (kind->cacheable) {
        fprintf(stderr, "refusing a {lazy} request for `%s`, which can have effects\n", kind->lang);
        *err = true;
        return NULL;
    }
    OValue *no_bindings = oval_map();
    OValue *result = run_shim(ev, kind->lang, kind->env_id, source, no_bindings ? no_bindings->data.map : NULL, err);
    oval_release(no_bindings);
    return result;
}

/* A value about to become source text has to be settled first. Running a {lazy}
 * block here is harmless. Running a {defer} block could repeat an effect that
 * nobody asked for, so that takes an explicit now(). Consumes `value`. */
static OValue *resolve_for_splice(OEvaluator *ev, OValue *value, bool *err) {
    if (!oval_is_request(value) || value->data.request.kind.tag != REQ_EVAL) return value;
    OValue *result = NULL;
    if (value->data.request.kind.cacheable) {
        result = force_block(ev, value, err);
    } else {
        fprintf(stderr, "cannot splice a {defer} block (`%s{defer}^`) into source text: "
                        "running it here could repeat its effects. Force it with now(...) first.\n",
                value->data.request.kind.lang ? value->data.request.kind.lang : "?");
        *err = true;
    }
    oval_release(value);
    return result;
}

/* Write a block's body as source text, with each nested block, call and $var
 * replaced by its value. If `deps` is given, the values are kept there too; it
 * needs room for `body_len` of them. */
static char *splice_body(OEvaluator *ev, const char *lang, ONode **body, size_t body_len,
                         OValue **deps, size_t *deps_len, bool *err) {
    SB buf; sb_init(&buf);
    for (size_t i=0; !*err && i<body_len; ++i) {
        ONode *ch = body[i];
        OValue *val = NULL;
        if (ch->tag == ONODE_RAW_TEXT) {
            sb_append(&buf, ch->data.text ? ch->data.text : "");
            continue;
        }
        if (ch->tag == ONODE_VAR_REF) {
            val = scope_lookup(ev, ch->data.var_name ? ch->data.var_name : "");
            if (!val) {
                if(!strcmp(lang,"text") || !strcmp(lang,"plain") || !strcmp(lang,"html") ||
                   !strcmp(lang,"markdown") || !strcmp(lang,"md") || !strcmp(lang,"latex") || !strcmp(lang,"tex")) {
                    sb_append(&buf,"$");sb_append(&buf,ch->data.var_name ? ch->data.var_name : "");
                } else {fprintf(stderr,"undefined O variable $%s\n",ch->data.var_name ? ch->data.var_name : "");*err=true;}
            }
        } else if (ch->tag == ONODE_TYPED_EXPR) {
            val = eval_typed_expr(ev, ch->data.typed_expr.lang, ch->data.typed_expr.env_id,
                                  ch->data.typed_expr.attr, ch->data.typed_expr.body,
                                  ch->data.typed_expr.body_len, err);
        } else if (ch->tag == ONODE_CALL) {
            val = eval_call(ev, ch->data.call.fn_name, ch->data.call.args, ch->data.call.args_len, err);
        }
        if (val && !*err) val = resolve_for_splice(ev, val, err);
        if (val && !*err) {
            char *r=NULL;
            if(ch->tag == ONODE_CALL && olang_node_is_code_splice(ch)) {
                if(val->tag==OVAL_STR || val->tag==OVAL_EXPR) r=strdup(val->data.str_val ? val->data.str_val : "");
                else if(val->tag==OVAL_NIX_EXPR) r=strdup(val->data.nix_expr.body ? val->data.nix_expr.body : "");
                else fprintf(stderr,"explicit code requires Text, Expr or NixExpr source\n");
            } else r=olang_render_child(lang, val);
            if(!r) *err=true;
            sb_append(&buf, r); free(r);
            if (deps && !*err) deps[(*deps_len)++] = oval_retain(val);
        }
        oval_release(val);
    }
    return sb_take(&buf);
}

/* {lazy} and {defer} capture a block instead of running it. Its nested blocks
 * and $vars are evaluated now, and their values become part of the request. */
static OValue *capture_block(OEvaluator *ev, const char *lang, uint32_t env_id, bool lazy,
                             ONode **body, size_t body_len, bool *err) {
    if (strcmp(lang, "nix_expr") == 0) {
        fprintf(stderr, "`nix_expr{%s}^` is redundant: nix_expr^ is already lazy\n", lazy ? "lazy" : "defer");
        *err = true;
    } else if (lazy && !is_inline_representation(lang)) {
        fprintf(stderr, "`%s{lazy}^` is invalid because %s can have effects. Use `%s{defer}^` instead.\n", lang, lang, lang);
        *err = true;
    }
    if (*err) return NULL;

    size_t deps_len = 0;
    OValue **deps = (OValue **)calloc(body_len + 1, sizeof(*deps));
    if (!deps) { *err = true; return NULL; }
    char *source = splice_body(ev, lang, body, body_len, deps, &deps_len, err);
    OValue *req = NULL;
    if (!*err) {
        RequestKind kind = {REQ_EVAL, (char *)lang, env_id, lazy, NULL, false};
        OValue *thunk = oval_thunk(source, deps, deps_len);
        req = oval_request(kind, thunk);
        oval_release(thunk);
        if (!req) *err = true;
    }
    for (size_t i=0; i<deps_len; ++i) oval_release(deps[i]);
    free(deps);
    free(source);
    return req;
}

static OValue *eval_typed_expr(OEvaluator *ev, const char *lang, uint32_t env_id,
                               const char *attr, ONode **body, size_t body_len, bool *err) {
    BlockOptions options;
    if (!parse_block_options(attr, lang, &options)) {
        *err = true;
        return NULL;
    }

    if (strcmp(lang, "quote") == 0) {
        char *src = reconstruct_source(body, body_len);
        OValue *v = oval_expr(src ? src : "");
        free(src);
        return v;
    }

    if (options.lazy || options.defer) return capture_block(ev, lang, env_id, options.lazy, body, body_len, err);

    if (strcmp(lang, "O") == 0) {
        ScopeEntry *enclosing = ev->scope_head;
        OValue *last = oval_null();
        for (size_t i = 0; i < body_len; ++i) {
            ONode *ch = body[i];
            if (!ch || (ch->tag == ONODE_RAW_TEXT && whitespace_only(ch->data.text))) continue;
            /* Bindings and expressions execute once, in their authored order. */
            OValue *v = eval_node(ev, ch, err);
            if (ch->tag != ONODE_LET_BINDING && v && !oval_is_null(v)) {
                oval_release(last);
                last = oval_retain(v);
            }
            oval_release(v);
            if (*err) break;
        }
        /* Keep the retained result alive after local bindings are released. */
        scope_restore(ev, enclosing);
        return last;
    }

    char *bodystr = splice_body(ev, lang, body, body_len, NULL, NULL, err);
    if(*err) {free(bodystr);return NULL;}

    if (is_inline_representation(lang)) {
        OValue *own_result = inline_result(lang, bodystr, err);
        free(bodystr);
        return own_result;
    }
    if (strcmp(lang, "nix_expr") == 0) {
        OValue *nx = oval_nix_expr(bodystr, NULL, 0);
        free(bodystr);
        return nx;
    }

    OValue *bmapv = oval_map();
    for(ScopeEntry *entry=ev->scope_head;entry;entry=entry->next) {
        if(!oval_map_get(bmapv,entry->name)) oval_map_set(bmapv,entry->name,entry->val);
    }
    OValue *result = run_shim(ev, lang, env_id, bodystr, bmapv ? bmapv->data.map : NULL, err);
    free(bodystr);
    oval_release(bmapv);
    return result;
}

static OValue *eval_node(OEvaluator *ev, ONode *node, bool *err) {
    if (!node) return oval_null();
    switch (node->tag) {
        case ONODE_RAW_TEXT:
            return oval_str(node->data.text ? node->data.text : "");
        case ONODE_VAR_REF:
            return scope_lookup(ev, node->data.var_name ? node->data.var_name : "");
        case ONODE_LET_BINDING: {
            OValue *v = eval_node(ev, node->data.let_binding.expr, err);
            if (!*err && node->data.let_binding.name &&
                !scope_bind(ev, node->data.let_binding.name, v)) *err = true;
            return v;
        }
        case ONODE_TYPED_EXPR:
            return eval_typed_expr(ev, node->data.typed_expr.lang, node->data.typed_expr.env_id,
                                   node->data.typed_expr.attr, node->data.typed_expr.body,
                                   node->data.typed_expr.body_len, err);
        case ONODE_CALL:
            return eval_call(ev, node->data.call.fn_name, node->data.call.args,
                             node->data.call.args_len, err);
        default:
            return oval_null();
    }
}

OValue *olang_evaluator_eval_document(OEvaluator *ev, ONodeList *nodes) {
    if (!ev) return oval_null();
    if (!nodes) { ev->had_error = true; return oval_null(); }
    char validation_error[512];
    if(!olang_validate_source_tree(nodes->items,nodes->len,validation_error,sizeof(validation_error))) {
        fprintf(stderr,"source validation error: %s\n",validation_error);
        ev->had_error=true;return oval_null();
    }
    bool outermost = ev->evaluation_depth == 0;
    if (outermost) ev->had_error = false;
    ev->evaluation_depth++;
    bool err = false;
    OValue *last = oval_null();

    /* first pass: bind top lets */
    for (size_t i=0; i<nodes->len; ++i) {
        ONode *n = nodes->items[i];
        if (n && n->tag == ONODE_LET_BINDING) {
            bool e2 = false;
            OValue *v = eval_node(ev, n, &e2);
            oval_release(v);
            if (e2) { err = true; break; }
        }
    }
    /* second: eval non-lets */
    for (size_t i=0; !err && i<nodes->len; ++i) {
        ONode *n = nodes->items[i];
        if (!n) continue;
        if (n->tag == ONODE_LET_BINDING) continue;
        bool e2 = false;
        OValue *v = eval_node(ev, n, &e2);
        if (e2) { err = true; oval_release(v); break; }
        if (v && !oval_is_null(v)) {
            /* skip pure whitespace raw text at top level (formatting) */
            int skip = 0;
            if (v->tag == OVAL_STR && v->data.str_val && whitespace_only(v->data.str_val)) skip = 1;
            if (!skip) {
                oval_release(last);
                last = oval_retain(v);
            }
        }
        oval_release(v);
    }
    if (err) {
        ev->had_error = true;
        oval_release(last);
        last = oval_null();
    }
    ev->evaluation_depth--;
    return last;
}

OValue *olang_eval_source(OEvaluator *ev, const char *src) {
    if (!ev || !src) return oval_null();
    StringSet *bs = ev->registered ? ev->registered : NULL;
    OParser p;
    parser_init(&p, src, bs);
    ONodeList *nodes = parser_parse(&p);
    if (!nodes) {
        fprintf(stderr, "eval_source parse error: %s\n", p.error_msg);
        ev->had_error = true;
        return oval_null();
    }
    OValue *r = olang_evaluator_eval_document(ev, nodes);
    onode_list_free(nodes);
    return r;
}
