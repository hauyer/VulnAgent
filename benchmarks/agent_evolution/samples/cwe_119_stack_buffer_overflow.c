#include <string.h>

/* CWE-119: stack buffer overflow via unbounded strcpy */
void copy_name(char *name) {
    char buffer[16];
    strcpy(buffer, name);  /* no size limit */
}

int main(int argc, char **argv) {
    if (argc > 1) {
        copy_name(argv[1]);
    }
    return 0;
}
