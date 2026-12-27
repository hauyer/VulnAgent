#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int parse_frame(const uint8_t *data, size_t size) {
    if (size < 2) return -1;
    volatile uint16_t len = (uint16_t)(data[0] | (data[1] << 8));
    char frame[8];
    if (len > sizeof(frame)) return -2;
    for (size_t i = 0; i < len; i++) {
        frame[i] = (char)((size >= 2 + i) ? data[2 + i] : 0);
    }
    return (int)frame[0];
}
int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    return parse_frame(data, size);
}
