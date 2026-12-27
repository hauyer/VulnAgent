#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    volatile int denom = (size ? (int)data[0] : 0);
    volatile int r = 100 / denom;
    return r;
}
