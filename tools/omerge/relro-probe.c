/* Observe actual loader protection for an absolute constant pointer table. */
#include <stdint.h>
#include <stdio.h>

int relro_value = 42;
int *const relro_pointer = &relro_value;

__attribute__((noinline)) int observe_table(const void *storage) {
    FILE *maps = fopen("/proc/self/maps", "r");
    char line[512], permissions[5];
    unsigned long start, end;
    uintptr_t address = (uintptr_t)storage;
    if (maps == NULL)
        return 2;
    while (fgets(line, sizeof(line), maps) != NULL) {
        if (sscanf(line, "%lx-%lx %4s", &start, &end, permissions) != 3)
            continue;
        if (start <= address && address + sizeof(relro_pointer) <= end) {
            int *value_pointer = *(int *const volatile *)storage;
            int value = *value_pointer;
            fclose(maps);
            printf("value=%d permissions=%c%c%c\n", value,
                   permissions[0], permissions[1], permissions[2]);
            return value == 42 && permissions[0] == 'r' &&
                   permissions[1] == '-' && permissions[2] == '-' ? 0 : 3;
        }
    }
    fclose(maps);
    return 4;
}

int main(void) {
    return observe_table(&relro_pointer);
}
