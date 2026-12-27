// cJSON parse+print fuzz harness (holdout track, M3).
// Exercises the full public surface of a parsed document: Duplicate (deep
// copy), Print, PrintUnformatted, plus a value walk that forces string
// escaping paths and the accessor helpers (GetArraySize/GetArrayItem/
// GetObjectItem/Is* predicates). Input is an arbitrary byte buffer;
// libFuzzer handles null-termination itself, so we NUL-terminate for the
// C string API.
//
// ISOLATION: this harness only calls generic traversal APIs on whatever the
// parser produced. It does NOT seed trigger inputs, name buggy functions,
// or assume any particular defect.
#include "cJSON.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

static void walk_tree(const cJSON* node, int depth) {
  if (!node || depth > 64) return;
  // Cover the Is* type predicates (pure field reads).
  (void)cJSON_IsInvalid(node);
  (void)cJSON_IsFalse(node);
  (void)cJSON_IsTrue(node);
  (void)cJSON_IsBool(node);
  (void)cJSON_IsNull(node);
  (void)cJSON_IsNumber(node);
  (void)cJSON_IsString(node);
  (void)cJSON_IsArray(node);
  (void)cJSON_IsObject(node);
  (void)cJSON_IsRaw(node);
  if (cJSON_IsArray(node)) {
    int n = cJSON_GetArraySize(node);
    for (int i = 0; i < n; i++) {
      walk_tree(cJSON_GetArrayItem(node, i), depth + 1);
    }
  } else if (cJSON_IsObject(node)) {
    cJSON* it = node->child;
    while (it) {
      if (it->string) {
        (void)cJSON_GetObjectItem(node, it->string);
        (void)cJSON_GetObjectItemCaseSensitive(node, it->string);
      }
      walk_tree(it, depth + 1);
      it = it->next;
    }
  }
}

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
    // Generic traversal: forces the accessor helpers without targeting any
    // particular bug.
    walk_tree(root, 0);
    if (dup) {
      char* dup_pretty = cJSON_Print(dup);
      free(dup_pretty);
      (void)cJSON_Compare(root, dup, 1);
      cJSON_Delete(dup);
    }
    cJSON_Delete(root);
  }
  free(buf);
  return 0;
}
