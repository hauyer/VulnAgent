#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *dst = (char *)malloc(16);
    char *src = (char *)malloc(size + 1);
    if (!dst || !src) { free(dst); free(src); return 0; }
    memcpy(src, data, size);
    src[size] = 0;
    size_t n = size > 15 ? 15 : size;
    memcpy(dst, src, n);
    dst[n] = 0;
    free(src);
    free(dst);
    return 0;
}
