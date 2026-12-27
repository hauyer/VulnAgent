/* yajl-2.1.0 fuzz harness: yajl_tree_parse entry (string-handling class).
 *
 * yajl_tree_parse takes a NUL-terminated C string (it internally uses
 * strlen), so the harness copies the fuzzer input into a NUL-terminated
 * buffer before parsing. The tree API exercises the full lex/parser stack.
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include "yajl_tree.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > (1u << 20)) return 0;
  char* buf = (char*)malloc(size + 1);
  if (!buf) return 0;
  memcpy(buf, data, size);
  buf[size] = '\0';
  char errbuf[256] = {0};
  yajl_val root = yajl_tree_parse(buf, errbuf, sizeof(errbuf));
  if (root) yajl_tree_free(root);
  free(buf);
  return 0;
}
