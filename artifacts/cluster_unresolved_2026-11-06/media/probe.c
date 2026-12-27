#include <archive.h>
#include <archive_entry.h>
#include <stdio.h>

/* 目标源码构建的独立探针：注册全部 filter/format（含 lzip），
 * 用于 src_fuzzer 未注册 lzip bidder 的 G8 行级验证。 */
int main(int argc, char **argv) {
    if (argc < 2) return 2;
    struct archive *a = archive_read_new();
    archive_read_support_filter_all(a);
    archive_read_support_format_all(a);
    int rc = archive_read_open_filename(a, argv[1], 1 << 20);
    long long bytes = 0;
    int entries = 0;
    if (rc == 0) {
        struct archive_entry *e;
        char buf[4096];
        int st;
        while ((st = archive_read_next_header(a, &e)) == ARCHIVE_OK ||
               st == ARCHIVE_WARN) {
            entries++;
            la_ssize_t n;
            while ((n = archive_read_data(a, buf, sizeof buf)) > 0) bytes += n;
        }
    }
    printf("OPEN=%d ENTRIES=%d BYTES=%lld\n", rc, entries, bytes);
    if (rc != 0) printf("ERR=%s\n", archive_error_string(a));
    archive_read_free(a);
    return 0;
}
