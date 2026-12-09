/* Authored compiler diagnostic; this is not a replacement runtime provider. */
__attribute__((noinline)) long protected_leaf(long value) {
    return value * 3 + 7;
}

__attribute__((noinline)) long protected_caller(long value) {
    volatile long live = value + 5;
    return protected_leaf(value) + live;
}
