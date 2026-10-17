#include <string.h>

/* Clean baseline: defensive copies only (no intended vulnerability). */
void copy_safe(char *dst, size_t cap, const char *src) {
    if (!dst || !src || cap == 0) {
        return;
    }
    strncpy(dst, src, cap - 1);
    dst[cap - 1] = '\0';
}

int main(int argc, char **argv) {
    char buffer[32];
    copy_safe(buffer, sizeof(buffer), argc > 1 ? argv[1] : "default");
    return 0;
}
