#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "eval.h"
#include "parser.h"
#include "scheduler.h"
#include "value.h"

/* {lazy} and {defer} capture a block to run later. The rules are in
 * docs/REFERENCE.md ("Lazy and deferred blocks"), and the expected results are
 * what the Rust runtime gives for the same programs. */

static int failures = 0;

static void check(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        failures++;
    }
}

static OValue *evaluate(OEvaluator *evaluator, const StringSet *backends, const char *source) {
    OParser parser;
    ONodeList *nodes;
    OValue *value;

    parser_init(&parser, source, backends);
    nodes = parser_parse(&parser);
    if (!nodes) {
        fprintf(stderr, "FAIL: parse before evaluation: %s\n", parser.error_msg);
        failures++;
        return NULL;
    }
    value = olang_evaluator_eval_document(evaluator, nodes);
    onode_list_free(nodes);
    return value;
}

/* Compare a whole program's result with its wire form. */
static void expect(OEvaluator *evaluator, const StringSet *backends, const char *source,
                   const char *expected, const char *message) {
    OValue *value = evaluate(evaluator, backends, source);
    char *actual = value ? oval_to_json(value) : NULL;
    if (!actual || strcmp(actual, expected) != 0 || olang_evaluator_had_error(evaluator)) {
        fprintf(stderr, "FAIL: %s\n  expected %s\n  got      %s%s\n", message, expected,
                actual ? actual : "<null>",
                olang_evaluator_had_error(evaluator) ? " and an error" : "");
        failures++;
    }
    free(actual);
    oval_release(value);
}

static void expect_error(OEvaluator *evaluator, const StringSet *backends, const char *source,
                         const char *message) {
    OValue *value = evaluate(evaluator, backends, source);
    check(olang_evaluator_had_error(evaluator), message);
    oval_release(value);
}

static char *fingerprint_of(OEvaluator *evaluator, const StringSet *backends, const char *source) {
    OValue *value = evaluate(evaluator, backends, source);
    char *id = NULL;
    check(value && value->tag == OVAL_REQUEST, "a captured block is a Request");
    if (value && value->tag == OVAL_REQUEST) id = oval_content_identity(value);
    oval_release(value);
    return id;
}

static void test_capture(OEvaluator *evaluator, const StringSet *backends) {
    OValue *value = evaluate(evaluator, backends,
                             "html{lazy}^(<p>python^(6 * 7)_python</p>)_html{lazy}");
    char *one, *two, *text, *same;

    check(value && value->tag == OVAL_REQUEST && value->data.request.kind.cacheable,
          "a {lazy} block is a cacheable Request");
    if (value && value->tag == OVAL_REQUEST) {
        const OValue *thunk = value->data.request.source;
        check(strcmp(thunk->data.nix_expr.body, "<p>42</p>") == 0,
              "a nested block's result is part of the captured source");
        check(thunk->data.nix_expr.deps_len == 1 &&
                  thunk->data.nix_expr.deps[0]->tag == OVAL_INT &&
                  thunk->data.nix_expr.deps[0]->data.int_val == 42,
              "the nested value itself is kept as a dependency");
    }
    oval_release(value);

    one = fingerprint_of(evaluator, backends, "html{lazy}^(python^(1)_python)_html{lazy}");
    two = fingerprint_of(evaluator, backends, "html{lazy}^(python^(2)_python)_html{lazy}");
    text = fingerprint_of(evaluator, backends, "html{lazy}^(python^('1')_python)_html{lazy}");
    same = fingerprint_of(evaluator, backends, "html{lazy}^(python^(3 - 2)_python)_html{lazy}");
    check(one && two && strcmp(one, two) != 0, "different nested results give different fingerprints");
    check(one && text && strcmp(one, text) != 0, "1 and \"1\" give different fingerprints");
    check(one && same && strcmp(one, same) == 0, "equal nested results give equal fingerprints");
    free(one);
    free(two);
    free(text);
    free(same);
}

static void test_now(OEvaluator *evaluator, const StringSet *backends) {
    expect(evaluator, backends,
           "let x = python^(41)_python\nlet d = python{defer}^($x + 1)_python{defer}\nnow($d)",
           "{\"t\":\"int\",\"v\":42}", "now() runs a deferred block with the values it captured");
    expect(evaluator, backends,
           "O^(\nlet x = python^(41)_python\nlet d = python{defer}^($x + 1)_python{defer}\nnow($d)\n)_O",
           "{\"t\":\"int\",\"v\":42}", "now() works inside an O block");
    expect(evaluator, backends,
           "let a = html{lazy}^(<b>hi</b>)_html{lazy}\nnow($a)",
           "{\"t\":\"html\",\"v\":\"<b>hi</b>\"}", "a forced html block is html");
    expect(evaluator, backends,
           "let a = text{defer}^(<b>hi</b>)_text{defer}\nnow($a)",
           "{\"t\":\"str\",\"v\":\"<b>hi</b>\"}", "a forced text block is text");
    expect(evaluator, backends,
           "let c = text^(1 + 2)_text\nlet a = python{defer}^($!c)_python{defer}\nnow($a)",
           "{\"t\":\"int\",\"v\":3}", "an explicit code splice is captured as code");

    expect(evaluator, backends,
           "let d = python[21]{defer}^(n = globals().get('n', 0) + 1; n)_python[21]{defer}\n"
           "python[21]^(globals().get('n', 'not run'))_python[21]",
           "{\"t\":\"str\",\"v\":\"not run\"}", "capturing a deferred block doesn't run it");
    expect(evaluator, backends,
           "let d = python[22]{defer}^(n = globals().get('n', 0) + 1; n)_python[22]{defer}\n"
           "let first = now($d)\nnow($d)",
           "{\"t\":\"int\",\"v\":2}", "a deferred block runs again every time it is forced");
    expect(evaluator, backends,
           "let d = python{defer}^(left_over = 5; left_over)_python{defer}\nlet v = now($d)\n"
           "python^(globals().get('left_over', 'clean'))_python",
           "{\"t\":\"str\",\"v\":\"clean\"}", "a forced bare block keeps nothing in its environment");

    expect_error(evaluator, backends, "let t = text^(x)_text\nnow($t)",
                 "now() refuses a value that isn't a Request");
    expect_error(evaluator, backends, "let d = python{defer}^(1 / 0)_python{defer}\nnow($d)",
                 "an error in a deferred block is reported when it runs");
    expect(evaluator, backends,
           "let d = python{defer}^(1 / 0)_python{defer}\ntext^(fine)_text",
           "{\"t\":\"str\",\"v\":\"fine\"}", "an error in a deferred block isn't reported before it runs");
}

static void test_splice(OEvaluator *evaluator, const StringSet *backends) {
    expect(evaluator, backends,
           "let a = html{lazy}^(<p>python^(1)_python</p>)_html{lazy}\nhtml^(<div>$a</div>)_html",
           "{\"t\":\"html\",\"v\":\"<div><p>1</p></div>\"}", "splicing a {lazy} block runs it first");
    expect(evaluator, backends,
           "html^(<div>html{lazy}^(<p>python^(1)_python</p>)_html{lazy}</div>)_html",
           "{\"t\":\"html\",\"v\":\"<div><p>1</p></div>\"}", "a nested {lazy} block is run in place");
    expect(evaluator, backends,
           "let t = text^(<b>&</b>)_text\nlet a = html{lazy}^(<p>$t</p>)_html{lazy}\nnow($a)",
           "{\"t\":\"html\",\"v\":\"<p>&lt;b&gt;&amp;&lt;/b&gt;</p>\"}",
           "text captured into html is escaped once");
    expect(evaluator, backends,
           "let d = python{defer}^(6 * 7)_python{defer}\nlet v = now($d)\n"
           "let p = html{lazy}^(<p>$v</p>)_html{lazy}\nhtml^(<div>$p</div>)_html",
           "{\"t\":\"html\",\"v\":\"<div><p>42</p></div>\"}", "deferred and lazy blocks compose");

    expect_error(evaluator, backends,
                 "let d = python{defer}^(1)_python{defer}\nhtml^(<p>$d</p>)_html",
                 "splicing a {defer} block needs an explicit now()");
    expect_error(evaluator, backends,
                 "html{lazy}^(python{defer}^(1)_python{defer})_html{lazy}",
                 "a {defer} block can't be captured unforced inside another block");
    expect_error(evaluator, backends, "html{lazy}^(python^(1 / 0)_python)_html{lazy}",
                 "an error in a nested block stops the capture");
}

static void test_attributes(OEvaluator *evaluator, const StringSet *backends) {
    expect_error(evaluator, backends, "python{lazy}^(1)_python{lazy}",
                 "{lazy} is refused for a language that can have effects");
    expect_error(evaluator, backends, "nix_expr{lazy}^(1)_nix_expr{lazy}",
                 "{lazy} is refused on nix_expr, which is already lazy");
    expect_error(evaluator, backends, "nix_expr{defer}^(1)_nix_expr{defer}",
                 "{defer} is refused on nix_expr, which is already lazy");
    expect_error(evaluator, backends, "O{lazy}^(text^(x)_text)_O{lazy}",
                 "{lazy} is refused on the structural O block");
    expect_error(evaluator, backends, "O{network}^(text^(x)_text)_O{network}",
                 "a permission without an evaluation policy is refused on O");
    expect_error(evaluator, backends, "quote{lazy}^(abc)_quote{lazy}",
                 "quote cannot bypass lazy validation");
    expect_error(evaluator, backends, "quote{defer}^(abc)_quote{defer}",
                 "quote cannot bypass defer validation");
    expect_error(evaluator, backends, "quote{cap=x}^(abc)_quote{cap=x}",
                 "quote refuses capability attributes");
    expect_error(evaluator, backends, "text{lazy,lazy}^(x)_text{lazy,lazy}",
                 "a cacheable policy cannot repeat");
    expect_error(evaluator, backends,
                 "python{defer, defer}^(python[23]^(touched=1; touched)_python[23])_python{defer, defer}",
                 "a duplicate defer is rejected before capture");
    expect(evaluator, backends, "python[23]^(globals().get('touched', 'clean'))_python[23]",
           "{\"t\":\"str\",\"v\":\"clean\"}", "invalid attributes never run nested code");

    const char *invalid[] = {
        "lazy,defer", "defer,lazy", "defer,cap=x,cap=x", "defer,cap=x,cap=y",
        "defer,cap=4bad", "defer,cap=bad-name", "defer,network, network",
        "fs_read,defer,fs_read", "defer,fs_write,fs_write", "defer,process,process", "defer,unknown"
    };
    char source[256];
    for (size_t i = 0; i < sizeof(invalid) / sizeof(invalid[0]); ++i) {
        snprintf(source, sizeof(source), "python{%s}^(23)_python{%s}", invalid[i], invalid[i]);
        expect_error(evaluator, backends, source, invalid[i]);
    }
    const char *malformed[] = {"", " ", "defer,", ",defer", "defer,,network", "defer, \t,network",
                               "defer,\vnetwork", "defer,cap=", "defer,cap=x=y", "defer,cap=bad name"};
    for (size_t i = 0; i < sizeof(malformed) / sizeof(malformed[0]); ++i) {
        OParser parser;
        snprintf(source, sizeof(source), "python{%s}^(23)_python{%s}", malformed[i], malformed[i]);
        parser_init(&parser, source, backends);
        ONodeList *nodes = parser_parse(&parser);
        check(!nodes && parser.error_msg[0], source);
        onode_list_free(nodes);
    }
    expect(evaluator, backends,
           "let d = python{ defer, cap=_box1,fs_read, fs_write, network,process }^(20+3)"
           "_python{ defer, cap=_box1,fs_read, fs_write, network,process }\nnow($d)",
           "{\"t\":\"int\",\"v\":23}", "distinct attributes and an identifier are accepted");
    expect(evaluator, backends, "text^(python{defer,} is text)_text",
           "{\"t\":\"str\",\"v\":\"python{defer,} is text\"}", "ordinary braces are not openers");
    expect(evaluator, backends, "text^(python{defer,\nnetwork}^(23)_python{defer,\nnetwork})_text",
           "{\"t\":\"str\",\"v\":\"python{defer,\\nnetwork}^(23)_python{defer,\\nnetwork}\"}",
           "an attribute opener never spans a line break");
}

/* Earlier versions stored an unrun request on disk as its own answer. */
static void test_unrun_requests_are_not_cached(OEvaluator *evaluator, const StringSet *backends,
                                               const char *cache_dir) {
    char entry[512];
    OAutonomousScheduler *scheduler = olang_autonomous_scheduler_new_with_dir(cache_dir);
    ODiskCache *disk = olang_disk_cache_new(cache_dir);
    OValue *request = evaluate(evaluator, backends, "python{defer}^(20 + 3)_python{defer}");
    char *fingerprint = oval_content_identity(request);
    OValue *result = olang_scheduler_execute(scheduler, request);
    OValue *cached = olang_scheduler_cache_get(scheduler, fingerprint);

    check(cached == NULL, "the scheduler doesn't cache a request it can't perform");
    oval_release(cached);
    oval_release(result);

    olang_disk_cache_put(disk, fingerprint, request);
    expect(evaluator, backends, "let d = python{defer}^(20 + 3)_python{defer}\nnow($d)",
           "{\"t\":\"int\",\"v\":23}", "an old cache entry can't stand in for a deferred block");
    snprintf(entry, sizeof(entry), "%s/%s.json", cache_dir, fingerprint);
    remove(entry);
    free(fingerprint);
    oval_release(request);
    olang_disk_cache_free(disk);
    olang_autonomous_scheduler_free(scheduler);
}

int main(int argc, char **argv) {
    const char *languages[] = {"O", "text", "html", "python", "nix_expr", "quote"};
    char cache_home[] = "/tmp/o-deferred-test-XXXXXX";
    char *cache_dir;
    StringSet *backends;
    OEvaluator *evaluator;

    if (argc != 2) {
        fprintf(stderr, "usage: %s <shim-dir>\n", argv[0]);
        return 2;
    }
    /* Keep the test out of the user's own cache. */
    if (!mkdtemp(cache_home) || setenv("XDG_CACHE_HOME", cache_home, 1) != 0) {
        perror("FAIL: temporary cache");
        return 1;
    }
    backends = string_set_new();
    evaluator = olang_evaluator_new(argv[1]);
    cache_dir = olang_disk_cache_default_dir();
    check(backends && evaluator && cache_dir, "test evaluator and backend set are allocated");
    if (backends && evaluator && cache_dir) {
        for (size_t i = 0; i < sizeof(languages) / sizeof(languages[0]); i++) {
            string_set_add(backends, languages[i]);
        }
        check(olang_evaluator_set_registered(evaluator, backends), "test backends are registered");
        test_capture(evaluator, backends);
        test_now(evaluator, backends);
        test_splice(evaluator, backends);
        test_attributes(evaluator, backends);
        test_unrun_requests_are_not_cached(evaluator, backends, cache_dir);
    }
    olang_evaluator_free(evaluator);
    string_set_free(backends);
    if (cache_dir) rmdir(cache_dir);
    free(cache_dir);
    check(rmdir(cache_home) == 0, "nothing else was written to the cache");
    if (failures != 0) {
        fprintf(stderr, "%d deferred block checks failed\n", failures);
        return 1;
    }
    puts("PASS: C17 lazy and deferred blocks capture, run, splice and fail like the Rust runtime");
    return 0;
}
