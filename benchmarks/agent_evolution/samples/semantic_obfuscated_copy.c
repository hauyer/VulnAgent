#include <string.h>

/* Semantic sample: the risky copy is reached through a function pointer, so a
 * plain "strcpy(" rule auditor misses it.  Intended CWE-120 (block copy
 * without size check). */
typedef char *(*copy_fn_t)(char *, const char *);

void copy_via_pointer(char *dst, const char *src) {
    copy_fn_t copy_fn = strcpy;  /* no size limit */
    copy_fn(dst, src);
}

int main(int argc, char **argv) {
    char buffer[16];
    if (argc > 1) {
        copy_via_pointer(buffer, argv[1]);
    }
    return 0;
}
