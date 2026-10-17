#include <string.h>

/* CWE-120: heap/block copy without size check */
void copy_block(char *dst, size_t dst_cap, const char *src, size_t src_len) {
    memcpy(dst, src, src_len);  /* no check against dst_cap */
}

int main(void) {
    char big[64] = "0123456789abcdef";
    char small[8];
    copy_block(small, sizeof(small), big, sizeof(big));  /* overflows small */
    return 0;
}
