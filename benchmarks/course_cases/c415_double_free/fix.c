#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    char *p = (char *)malloc(16);
    if (!p) return 0;
    free(p);
    p = NULL;
    if (p) free(p);
    return 0;
}
