#include <cstdint>
#include <cstddef>
#include <cstdio>
#include <cstdlib>
extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    FILE *f = fopen(argv[1], "rb");
    if (!f) return 2;
    if (fseek(f, 0, SEEK_END) != 0) return 2;
    long n = ftell(f);
    if (n < 0) return 2;
    fseek(f, 0, SEEK_SET);
    uint8_t *buf = (uint8_t *)malloc((size_t)n ? (size_t)n : 1);
    if (!buf) return 2;
    size_t got = fread(buf, 1, (size_t)n, f);
    fclose(f);
    int rc = LLVMFuzzerTestOneInput(buf, got);
    free(buf);
    return rc;
}
