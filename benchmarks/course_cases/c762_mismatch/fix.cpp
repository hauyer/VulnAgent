#include <cstdlib>
#include <cstdint>
#include <cstddef>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
    (void)data; (void)size;
    int *p = new int[16];
    delete[] p;
    return 0;
}
