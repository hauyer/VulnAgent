#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    void *ctx = malloc(40);
    if (!ctx) return 0;
    if (size && data[0] == 0xff) {
        free(ctx);  /* release on error path */
        return 0;
    }
    free(ctx);
    return 0;
}
