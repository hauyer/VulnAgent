#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    uint32_t cnt = (size ? (uint32_t)data[0] : 0);
    if (cnt == 0) return 0;
    uint64_t *vals = (uint64_t *)malloc(cnt * sizeof(uint64_t));
    if (!vals) return 0;
    for (uint32_t i = 0; i < cnt; i++) vals[i] = (uint64_t)i;
    free(vals);
    return 0;
}
