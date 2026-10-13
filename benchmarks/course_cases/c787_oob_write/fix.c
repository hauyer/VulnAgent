#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static void store(int *table, size_t count, size_t idx, int value) {
    if (idx < count) table[idx] = value;
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    int *table = (int *)malloc(4 * sizeof(int));
    if (!table) return 0;
    volatile size_t idx = data[0];
    store(table, 4, idx, 0x41414141);
    free(table);
    return 0;
}
