#include <stdlib.h>

/* CWE-415: double free */
void cleanup(int *p) {
    free(p);
}

void close_twice(int *p) {
    cleanup(p);
    free(p);  /* second free of the same pointer */
}

int main(void) {
    int *p = (int *)malloc(32 * sizeof(int));
    if (p) {
        close_twice(p);
    }
    return 0;
}
