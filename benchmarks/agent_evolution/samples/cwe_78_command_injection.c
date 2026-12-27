#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* CWE-78: OS command injection via system() */
void run_ping(const char *host) {
    char cmd[128];
    sprintf(cmd, "ping -c 1 %s", host);  /* host unvalidated */
    system(cmd);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        run_ping(argv[1]);
    }
    return 0;
}
