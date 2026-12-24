#include <stdint.h>
#include <stdio.h>
static uint64_t mask(int64_t a, int64_t b, uint64_t ua, uint64_t ub) {
  int bits[10] = {a < b, a <= b, a > b, a >= b, a == b, a != b, ua < ub, ua <= ub, ua > ub, ua >= ub};
  uint64_t m = 0; for (int i = 0; i < 10; i++) if (bits[i]) m |= 1ULL << i; return m; }
int main(void) {
  printf("%llu\n", (unsigned long long)mask(-1, 0, UINT64_MAX, 1));
  printf("%llu\n", (unsigned long long)mask(INT64_MIN, INT64_MAX, 1ULL << 63, (1ULL << 63) - 1));
  printf("%llu\n", (unsigned long long)mask(7, 7, 7, 7));
  printf("%llu\n", (unsigned long long)mask(5, -5, 5, (uint64_t)-5));
  uint64_t s = 0; for (uint64_t i = 1; i <= 1000; i++) s += i; printf("%llu\n", (unsigned long long)s);
  uint64_t n = 27, steps = 0; while (n != 1) { n = n % 2 == 0 ? n / 2 : 3 * n + 1; steps++; } printf("%llu\n", (unsigned long long)steps);
  uint64_t count = 0; for (uint64_t c = 2; c < 2000; c++) { int p = 1; for (uint64_t d = 2; d * d <= c; d++) if (c % d == 0) { p = 0; break; } count += p; }
  printf("%llu\n", (unsigned long long)count);
  uint64_t a = 0, b = 1; for (int i = 0; i < 90; i++) { uint64_t t = a + b; a = b; b = t; } printf("%llu\n", (unsigned long long)a);
  uint64_t tot = 0; for (uint64_t i = 1; i <= 100; i++) { if (i % 3 == 0) continue; tot += i; } printf("%llu\n", (unsigned long long)tot);
  return 0; }
