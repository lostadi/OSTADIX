#include <math.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "value.h"

/* These vectors cover specific representations shared by C17 and Rust.
 * Compare ordinary results with `O --json` (result_content_identity).
 * For internal values see crates/ostadix-api/src/value.rs. */

static int failures = 0;

static void check(int condition, const char *message) {
    if (!condition) {
        fprintf(stderr, "FAIL: %s\n", message);
        failures++;
    }
}

/* Consumes `value`. */
static void expect_identity(const char *name, OValue *value, const char *expected) {
    char *actual = oval_content_identity(value);
    if (actual == NULL || strcmp(actual, expected) != 0) {
        fprintf(stderr, "FAIL: %s identity\n  expected %s\n  got      %s\n",
                name, expected, actual != NULL ? actual : "<null>");
        failures++;
    }
    free(actual);
    oval_release(value);
}

/* Consumes both values. */
static void expect_same_text_but_distinct(const char *name, OValue *a, OValue *b) {
    char *a_text = oval_splice_repr(a);
    char *b_text = oval_splice_repr(b);
    char *a_id = oval_content_identity(a);
    char *b_id = oval_content_identity(b);
    check(a_text && b_text && strcmp(a_text, b_text) == 0, "the pair renders to the same text");
    if (!a_id || !b_id || strcmp(a_id, b_id) == 0) {
        fprintf(stderr, "FAIL: %s share an identity\n", name);
        failures++;
    }
    free(a_text);
    free(b_text);
    free(a_id);
    free(b_id);
    oval_release(a);
    oval_release(b);
}

/* Consumes the items. */
static OValue *list_of(OValue **items, size_t len) {
    OValue *list = oval_list(items, len);
    for (size_t i = 0; i < len; i++) oval_release(items[i]);
    return list;
}
#define LIST(...) list_of((OValue *[]){__VA_ARGS__}, sizeof((OValue *[]){__VA_ARGS__}) / sizeof(OValue *))

/* Consumes `value`. */
static void put(OValue *map, const char *key, OValue *value) {
    oval_map_set(map, key, value);
    oval_release(value);
}

static OValue *wire_blob(const char *base64) {
    char json[128];
    snprintf(json, sizeof(json), "{\"t\":\"blob\",\"v\":\"%s\",\"mime\":\"text/plain\"}", base64);
    return oval_from_json(json);
}

static OValue *eval_request(const char *lang, uint32_t env_id, bool cacheable, const char *body) {
    RequestKind kind = {REQ_EVAL, (char *)lang, env_id, cacheable, NULL, false};
    OValue *thunk = oval_thunk(body, NULL, 0);
    OValue *request = oval_request(kind, thunk);
    oval_release(thunk);
    return request;
}

static void test_matches_rust(void) {
    OValue *map;
    OValue *inner;

    expect_identity("null", oval_null(),
                    "ea31bf88c59265e6183e30bafbbfa435a4a7d232d442f5e5d6121f350ecd83fb");
    expect_identity("true", oval_bool(true),
                    "6e47d0b8b8a7aa9e7f49c3102e599420e64cbd32480226dca13c73bdf6394da5");
    expect_identity("1", oval_int(1),
                    "7288d0b663f2e3768c600ce0548be4537cbd8b8bde2f6e780485f850a80dd6da");
    expect_identity("-42", oval_int(-42),
                    "853b2ad4bb833c62526d0858785bd92f4786a0c9c2b5f448f9163919275b8183");
    expect_identity("largest int", oval_int(INT64_MAX),
                    "a8d8782f80a928b361cc44ea7b627a3ecda98c7ff8b1ac154e8d8efa43a55e4a");
    expect_identity("smallest int", oval_int(INT64_MIN),
                    "c0664781d53ea613cd46837748cc2404d43c0de7599f243e88e0a840afeb74c9");
    expect_identity("1.0", oval_float(1.0),
                    "93e8526fbde3a9b0774a7db823aaeb3e77c2042d6f0cfa4e155f9e3a4e3666f6");
    expect_identity("-0.0", oval_float(-0.0),
                    "5e0937a3cda4bc34311438c851f5dc623215749d7b406db1b131bbbb0ccab903");
    expect_identity("infinity", oval_float(INFINITY),
                    "09ec3a5ffc9cb80f48c35ca2eef29857bf8d739635d97d4b56bda06a49fc6d26");
    expect_identity("text 1", oval_str("1"),
                    "f2210f2beead56877f6061f702776d579b6335424ffd1249136eed1ad7571c23");
    expect_identity("text true", oval_str("true"),
                    "56c0ff4fe46176834d3761a156e3cc404fcfb6bf8e684c9476ba0f5e12585f1b");
    expect_identity("empty text", oval_str(""),
                    "7266303b918eecc3bda7db3632cfd237749eb6dfa535738ae9ef190a9fe78d59");
    expect_identity("non-ASCII text", oval_str("Bostanabad \xc9\x99\xc4\x9f"),
                    "a004cd3c3d1d0ba78675b6c5765753085ec1e8542a07a32806595b38e7a597ac");
    expect_identity("text <b>x</b>", oval_str("<b>x</b>"),
                    "1c52553282cdd1eb420f6df3383cc24cdf60adc58025da72cd9391f0240813e6");
    expect_identity("html <b>x</b>", oval_html("<b>x</b>"),
                    "e655ba066489af426e94786b394a035c52deee2e69751080761e2fb74e78569d");
    expect_identity("quoted source", oval_expr("1 + 1"),
                    "c48b6c61c3aa3a21406231ee9c9035d7a2ba997f99cae48266ed21686db9ccdb");
    expect_identity("blob", oval_blob((const unsigned char *)"\x00\xff" "abc", 5, "application/octet-stream"),
                    "3b7b810caeafdbc555af32d15676c94abecdc9d55d66c340d09be94a8c4264d7");
    expect_identity("blob A", wire_blob("QQ=="),
                    "34336ebb169b2a03b58a703027914cc76c572e40e88b3dd326a5719caff1b186");
    /* Text that only a lenient decoder reads as A is a different value. */
    expect_identity("blob with text after its padding", wire_blob("QQ==QQ=="),
                    "bc6da6a14b4dc13501746b653f363b44ac3c1caddf002affc64f98fd28ea825e");
    expect_identity("blob with stray low bits", wire_blob("QR=="),
                    "14aaabd483b026a6566eff1efaa19ad1c7737904d7d0fabcfc60c929159905ed");
    expect_identity("blob that isn't base64", wire_blob("not base64!"),
                    "51bb6bd74ae651fc726430ae75e63ca3939e049d28655aacc30c0862cd77017b");
    expect_identity("empty list", oval_list(NULL, 0),
                    "82d867592d5b38d2bd5f7af4341052266464969b19e77956cf878b87f08599a6");
    expect_identity("empty map", oval_map(),
                    "f483665edc08b0f762293260d57248e91af43e2861d78491b08d6ae005c92762");
    expect_identity("nested list",
                    LIST(oval_int(1), oval_str("1"), oval_bool(true), oval_null(), LIST(oval_float(2.5))),
                    "5b07411f6568765f7be62e14d7450933d7af191ceef32ef13589bd3f2f176752");

    map = oval_map();
    inner = oval_map();
    put(inner, "n", oval_null());
    put(map, "\xc9\x99", inner);
    put(map, "b", oval_int(1));
    put(map, "a", oval_str("x"));
    expect_identity("map, whatever order its keys arrived in", map,
                    "c690c05eaa9b50a3472dbbc0160d58b730d5f0bf50db69e3442da1ebfada2c06");

    map = oval_map();
    put(map, "k", LIST(oval_float(1.5), oval_bool(false)));
    expect_identity("mixed list", LIST(oval_html("<i>"), oval_str("<i>"), map, oval_str("[1]")),
                    "40d699ff3a3eb1a63ee86cf3e17dcb8266e2e806baa23efe9f5b7090341f73c6");
}

static void test_requests_and_nested_values(void) {
    RequestKind activate = {REQ_ACTIVATE, NULL, 0, false, (char *)"/prof", true};
    const char *outputs[] = {"out", "dev"};
    OValue *dep = oval_str("x");
    OValue *path = oval_store_path("/p");

    expect_identity("[thunk]", LIST(oval_thunk("1 + 1", NULL, 0)),
                    "caa900287c3d810c6e27b0ff5d8ad21ee6223736da137a8ee5dbc83e3679966b");
    /* Generated by Rust OValue::request(...).content_identity() and
     * OValue::list(vec![request]).content_identity(). C17 has no live
     * authority identity or permission list in its RequestKind. */
    expect_identity("deferred block", eval_request("python", 7, false, "1 + 1"),
                    "292163c0313261fcf49b9c6589253b7fe50579ca6f3fd1d1979f5f60170bc96b");
    expect_identity("[deferred block]", LIST(eval_request("python", 7, false, "1 + 1")),
                    "b6a4ac17896b3eabd1ae5c0182658b282b4052f2f903b98dabdec6f1be07e681");
    expect_identity("lazy block", eval_request("html", UINT32_MAX, true, "hello"),
                    "213fa01722ef3fdebd8357c39684d056df39d0b5ad1f157e195858672195a1f8");
    expect_identity("[lazy block]", LIST(eval_request("html", UINT32_MAX, true, "hello")),
                    "a861e2d1a9ea0af4fdd83a83b8200b41f84cae784ff455cc34e5473713144d69");
    expect_identity("activation dry run", oval_request(activate, path),
                    "76988c75f9d078cd5a590a36478f10233ae5010403e585d8f3ee6890a3f4eca9");
    expect_identity("[activation dry run]", LIST(oval_request(activate, path)),
                    "2008781358ddad87b981075941fbf60d1f4f09ed8e492eae29caf174481dafae");
    activate.dry_run = false;
    expect_identity("activation", oval_request(activate, path),
                    "e1a489861743589d3f68416642e30a31e4b406f25cf66a13bba4b6d4e87ef71c");
    expect_identity("[activation]", LIST(oval_request(activate, path)),
                    "e14ed9ddb3009220b92f855f93274df8b1b005bfc29fb74f292bf6760d93c560");
    expect_identity("[nix_expr]", LIST(oval_nix_expr("pkgs.hello", NULL, 0)),
                    "93184f051fbe09e3108ce6631be897fd11ac1e49d37715de868457fbc3f451de");
    expect_identity("[derivation]",
                    LIST(oval_derivation("/nix/store/abc-hello.drv", outputs, 2, &dep, 1)),
                    "1441a24027d37e426eb58719b2d9b18ac754780d15ac00d78814301dc81b8e6d");
    expect_identity("[system, store path]", LIST(oval_system("/p"), oval_store_path("/p")),
                    "7c60f06b3c1cee4ab51678020aaedf6a68cc6da9db086e841e17664dda8e0823");
    oval_release(dep);
    oval_release(path);
}

/* These already name something by its path, so they keep the hash of the path. */
static void test_paths_keep_their_own_identity(void) {
    const char *hash = "7ff1369f8c25a79ee110e93cd6064677715853bb2880579000cc557e3c10df1f";
    expect_identity("derivation", oval_derivation("/nix/store/abc-hello.drv", NULL, 0, NULL, 0), hash);
    expect_identity("store path", oval_store_path("/nix/store/abc-hello.drv"), hash);
    expect_identity("system", oval_system("/nix/store/abc-hello.drv"), hash);
}

static void test_same_text_different_values(void) {
    OValue *number_map = oval_map();
    OValue *text_map = oval_map();

    expect_same_text_but_distinct("1 and \"1\"", oval_int(1), oval_str("1"));
    expect_same_text_but_distinct("true and \"true\"", oval_bool(true), oval_str("true"));
    expect_same_text_but_distinct("null and \"null\"", oval_null(), oval_str("null"));
    expect_same_text_but_distinct("html and text", oval_html("<b>x</b>"), oval_str("<b>x</b>"));
    expect_same_text_but_distinct("quoted source and text", oval_expr("1 + 1"), oval_str("1 + 1"));
    expect_same_text_but_distinct("[1] and [\"1\"]", LIST(oval_int(1)), LIST(oval_str("1")));
    put(number_map, "k", oval_int(1));
    put(text_map, "k", oval_str("1"));
    expect_same_text_but_distinct("{k: 1} and {k: \"1\"}", number_map, text_map);
}

/* The types of the values spliced into a captured block reach its fingerprint
 * only through their identities. */
static void test_dependency_types_reach_the_fingerprint(void) {
    OValue *number = oval_int(1);
    OValue *text = oval_str("1");
    OValue *from_number = oval_thunk("<p>1</p>", &number, 1);
    OValue *from_text = oval_thunk("<p>1</p>", &text, 1);
    char *a = oval_content_identity(from_number);
    char *b = oval_content_identity(from_text);
    check(a && b && strcmp(a, b) != 0, "thunks that spliced 1 and \"1\" have different fingerprints");
    free(a);
    free(b);
    oval_release(from_number);
    oval_release(from_text);
    oval_release(number);
    oval_release(text);
}

int main(void) {
    test_matches_rust();
    test_requests_and_nested_values();
    test_paths_keep_their_own_identity();
    test_same_text_different_values();
    test_dependency_types_reach_the_fingerprint();
    if (failures != 0) {
        fprintf(stderr, "%d content identity checks failed\n", failures);
        return 1;
    }
    puts("PASS: C17 content identities match the tested Rust vectors");
    return 0;
}
