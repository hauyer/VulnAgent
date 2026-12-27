#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    char *p = (char *)malloc(16);
    if (!p) return 0;
    volatile size_t off = (size ? (size_t)data[0] : 1);
    p[-(off ? off : 1)] = 'X';
    p[off % 16] = 'Y';
    free(p);
    return 0;
}
