#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    int *p = (int *)malloc(64);
    if (!p) return 0;
    p[0] = 1;
    free(p);
    ((volatile int *)p)[0] = 0xdead;
    return 0;
}
