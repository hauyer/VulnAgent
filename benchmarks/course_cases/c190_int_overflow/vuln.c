#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    if (size < 4) return 0;
    uint16_t count = (uint16_t)data[0] | ((uint16_t)data[1] << 8);
    uint16_t width = (uint16_t)data[2] | ((uint16_t)data[3] << 8);
    if (count == 0 || width == 0) return 0;
    uint16_t bytes = (uint16_t)(count * width);  /* 16-bit truncation -> 0 */
    char *buf = (char *)malloc((size_t)bytes + 1);
    if (!buf) return 0;
    for (uint32_t i = 0; i < count; i++) {
        for (uint32_t j = 0; j < width; j++) {
            buf[(size_t)i * width + j] = 'A';
        }
    }
    free(buf);
    return 0;
}
