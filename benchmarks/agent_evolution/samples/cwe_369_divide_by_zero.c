/* CWE-369: divide by zero */
int average(int total, int count) {
    return total / count;  /* count == 0 triggers division by zero */
}

int main(int argc, char **argv) {
    int total = 100;
    int count = argc - 1;  /* 0 when run without arguments */
    return average(total, count);
}
