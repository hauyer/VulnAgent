#include <stdio.h>
#include <string.h>

/* CWE-125: out-of-bounds read when index == size */
int read_index(const char *buf, size_t size, size_t idx) {
    return buf[idx];  /* no bounds check; idx == size reads one past the end */
}

int main(int argc, char **argv) {
    char data[8] = "abcdefg";
    size_t idx = (size_t)argc;
    printf("%d\n", read_index(data, 8, idx));
    return 0;
}
