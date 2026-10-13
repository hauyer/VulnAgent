/*
 * WP2 本地课程学习靶标：释放后访问（use-after-free）
 * 授权范围：仅用于 VulnAgent 课程设计的本地静态/动态学习实验，
 * 不接入任何外部系统。规则：create -> free -> use 在同一调用链中。
 */
#include <stdlib.h>

typedef struct {
    char *data;
    int len;
} Buffer;

Buffer *buffer_new(int size) {
    Buffer *b = (Buffer *)malloc(sizeof(Buffer));
    if (!b) return 0;
    b->data = (char *)malloc(size);
    b->len = size;
    return b;
}

void buffer_free(Buffer *b) {
    if (!b) return;
    free(b->data);
    free(b);
}

int buffer_read(const Buffer *b, int offset) {
    if (!b || offset < 0 || offset >= b->len) return -1;
    return b->data[offset];
}

int process(const char *raw) {
    (void)raw;
    Buffer *b = buffer_new(64);
    int v = buffer_read(b, 0);
    buffer_free(b);
    v += buffer_read(b, 1); /* UAF: access after free */
    return v;
}
