#include <stdlib.h>
#include <string.h>

/* CWE-190: integer overflow in size computation */
void *alloc_copy(const char *src, size_t n) {
    size_t total = n * 2 + 1;  /* overflow possible for large n */
    char *dst = (char *)malloc(total);
    if (dst) {
        memcpy(dst, src, n);
    }
    return dst;
}

int main(int argc, char **argv) {
    char payload[64] = "abc";
    void *copy = alloc_copy(payload, sizeof(payload));
    free(copy);
    return 0;
}
