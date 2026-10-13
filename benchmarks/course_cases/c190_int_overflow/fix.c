#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#include <stdint.h>
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    uint64_t count = (uint64_t)data[0] | ((uint64_t)data[1] << 8);
    uint64_t width = (uint64_t)data[2] | ((uint64_t)data[3] << 8);
    if (count == 0 || width == 0) return 0;
    if (width > (SIZE_MAX - 1) / count) return -1;
    size_t bytes = (size_t)(count * width);
    char *buf = (char *)malloc(bytes + 1);
    if (!buf) return 0;
    for (uint64_t i = 0; i < count; i++) {
        for (uint64_t j = 0; j < width; j++) {
            buf[(size_t)i * width + (size_t)j] = 'A';
        }
    }
    free(buf);
    return 0;
}
