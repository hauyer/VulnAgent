#include <stddef.h>

/* Semantic sample: NULL reaches the dereference through a call boundary and
 * the indexing uses a constant, so the simple "values[i]" rule auditor
 * misses it.  Intended CWE-476 (NULL pointer dereference). */
int first_element(int *values) {
    return values[0];  /* NULL values dereferenced */
}

int main(int argc, char **argv) {
    int *maybe = (argc > 1) ? (int *)(long)argv[1] : 0;
    return first_element(maybe);
}
