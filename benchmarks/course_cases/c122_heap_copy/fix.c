#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static void copy_block(const uint8_t *src, size_t len) {
    uint8_t *dst = (uint8_t *)malloc(8);
    if (!dst) return;
    if (len > 8) len = 8;
    for (size_t i = 0; i < len; i++) {
        dst[i] = src[i];
    }
    free(dst);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size) copy_block(data, size);
    return 0;
}
