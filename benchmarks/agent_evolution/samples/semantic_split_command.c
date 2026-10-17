#include <stdio.h>
#include <string.h>

/* Semantic sample: the command runs through popen(), which the "system("
 * rule auditor misses.  Intended CWE-78 (OS command injection). */
void run_ping_popen(const char *host) {
    char cmd[128];
    sprintf(cmd, "ping -c 1 %s", host);  /* host unvalidated */
    FILE *pipe = popen(cmd, "r");        /* command executed */
    if (pipe) {
        fclose(pipe);
    }
}

int main(int argc, char **argv) {
    if (argc > 1) {
        run_ping_popen(argv[1]);
    }
    return 0;
}
