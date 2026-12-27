#include <stddef.h>

/* CWE-476: NULL pointer dereference */
int sum(int *values, size_t n) {
    int s = 0;
    for (size_t i = 0; i < n; i++) {
        s += values[i];  /* values may be NULL */
    }
    return s;
}

int main(int argc, char **argv) {
    int *maybe = (argc > 1) ? (int *)(long)argv[1] : 0;
    return sum(maybe, 4);  /* NULL passed when no argument */
}
