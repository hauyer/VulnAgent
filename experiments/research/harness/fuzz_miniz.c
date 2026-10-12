// miniz inflate fuzz harness (holdout track, M3).
// Feeds arbitrary bytes as a compressed stream through the library's
// one-shot decompression entry point. The input is treated as a raw
// deflate/zlib stream regardless of content; correctness of decompression
// is the library's job.
#include "miniz.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>

#define OUT_CAP (1u << 20)

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 131072) {
    return 0;
  }
  unsigned char* out = (unsigned char*)malloc(OUT_CAP);
  if (!out) {
    return 0;
  }
  size_t out_len = OUT_CAP;
  mz_uncompress(out, &out_len, data, size);
  free(out);
  return 0;
}
