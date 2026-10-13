#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static int sum(const int *values, size_t n) {
    if (!values) return 0;
    int s = 0;
    for (size_t i = 0; i < n; i++) s += values[i];
    return s;
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    const int *p = (size && data[0]) ? (const int *)malloc(4 * sizeof(int)) : NULL;
    volatile int r = sum(p, 4);
    if (p) free((void *)p);
    return r;
}
