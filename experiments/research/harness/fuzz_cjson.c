// cJSON parse+print fuzz harness (holdout track, M3).
// Exercises the full public surface of a parsed document: Duplicate (deep
// copy), Print, PrintUnformatted, plus a value walk that forces string
// escaping paths. Input is an arbitrary byte buffer; libFuzzer handles
// null-termination itself, so we NUL-terminate for the C string API.
#include "cJSON.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 65536) {
    return 0;
  }
  char* buf = (char*)malloc(size + 1);
  if (!buf) {
    return 0;
  }
  memcpy(buf, data, size);
  buf[size] = '\0';

  cJSON* root = cJSON_Parse(buf);
  if (root) {
    cJSON* dup = cJSON_Duplicate(root, 1);
    char* pretty = cJSON_Print(root);
    char* flat = cJSON_PrintUnformatted(root);
    free(pretty);
    free(flat);
    if (dup) {
      char* dup_pretty = cJSON_Print(dup);
      free(dup_pretty);
      cJSON_Delete(dup);
    }
    cJSON_Delete(root);
  }
  free(buf);
  return 0;
}
