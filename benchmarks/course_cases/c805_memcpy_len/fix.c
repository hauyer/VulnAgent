#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static void store(const uint8_t *src, size_t len) {
    uint8_t *buf = (uint8_t *)malloc(16);
    if (!buf) return;
    size_t n = len > 16 ? 16 : len;
    memcpy(buf, src, n);
    free(buf);
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    store(data, size);
    return 0;
}
