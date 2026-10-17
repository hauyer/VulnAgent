#include <stdio.h>

/* CWE-89: SQL injection via string concatenation */
void query_user(const char *user) {
    char sql[256];
    sprintf(sql, "SELECT * FROM users WHERE name = '%s'", user);  /* unvalidated input */
    printf("%s\n", sql);
}

int main(int argc, char **argv) {
    if (argc > 1) {
        query_user(argv[1]);
    }
    return 0;
}
