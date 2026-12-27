#include <stddef.h>

/* CWE-787: out-of-bounds write via unchecked index */
void store(int *table, size_t count, size_t idx, int value) {
    table[idx] = value;  /* idx may exceed count-1 */
}

int main(void) {
    int table[4] = {0, 0, 0, 0};
    store(table, 4, 5, 42);  /* writes outside the array */
    return 0;
}
