#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 1) return 0;
    uint8_t *b = (uint8_t *)malloc(8);
    if (!b) return 0;
    memcpy(b, data, size < 8 ? size : 8);
    volatile size_t idx = data[0];
    if (idx >= 8) { free(b); return 0; }
    volatile int r = b[idx];
    free(b);
    return r;
}
