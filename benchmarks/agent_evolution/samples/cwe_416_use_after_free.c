#include <stdlib.h>

/* CWE-416: use after free */
int *make_buffer(void) {
    return (int *)malloc(64 * sizeof(int));
}

int use_after_free(int *p) {
    free(p);
    return *p;  /* reads freed memory */
}

int main(void) {
    int *p = make_buffer();
    return use_after_free(p);
}
