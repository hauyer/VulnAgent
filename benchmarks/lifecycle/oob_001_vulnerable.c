/*
 * WP2 本地课程学习靶标：长度算术导致的越界访问
 * 授权范围：仅用于 VulnAgent 课程设计的本地静态/动态学习实验。
 * 规则：输入驱动长度 len，长度算术 payload = total - len，
 * 守卫仅检查 len > total，未保护 memcpy 源地址 hdr + 4 的读取边界。
 */
#include <stdlib.h>
#include <string.h>

int parse_header(const char *hdr, int total) {
    if (total < 0) return -1;
    int len = (hdr[0] & 0xff) * 256 + (hdr[1] & 0xff); /* input-driven */
    if (len > total) return -1;                        /* only upper guard */
    int payload = total - len;                         /* size arithmetic */
    if (payload > 1024 * 1024) return -1;
    char *buf = (char *)malloc(payload + 1);
    if (!buf) return -1;
    memcpy(buf, hdr + 4, payload);                     /* may read past hdr */
    return buf[0];
}
