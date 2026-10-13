// miniz inflate + zip-container fuzz harness (holdout track, M3 round 9).
// Two entry faces so the fuzzer exercises both the raw deflate/zlib
// stream and the zip container parser:
//   - inputs starting with the ZIP local-file signature (PK\x03\x04) are
//     parsed as a zip archive (mz_zip_reader_*: headers, central
//     directory, and the first entry's extraction);
//   - everything else is treated as a raw deflate/zlib stream
//     (mz_uncompress).
// Correctness of decompression/parsing is the library's job.
#include "miniz.h"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

#define OUT_CAP (1u << 20)

static int run_zip(const uint8_t* data, size_t size) {
  mz_zip_archive zip;
  memset(&zip, 0, sizeof(zip));
  if (!mz_zip_reader_init_mem(&zip, data, size, 0)) {
    return 0;  // not a usable archive; nothing more to exercise
  }
  mz_uint n = mz_zip_reader_get_num_files(&zip);
  for (mz_uint i = 0; i < n && i < 8; i++) {
    mz_zip_archive_file_stat st;
    if (!mz_zip_reader_file_stat(&zip, i, &st)) {
      break;
    }
    // Whole-entry extraction exercises the linear decompressor.
    void* buf = mz_zip_reader_extract_to_heap(&zip, i, NULL, 0);
    free(buf);
    // Streaming entry read exercises the block/stateful decompressor and
    // the archive read cursor (encrypted/odd-flag entries included).
    if (mz_zip_reader_entry_open(&zip, i)) {
      unsigned char chunk[4096];
      mz_uint total = 0;
      while (total < (1u << 22)) {
        mz_uint got = mz_zip_reader_entry_read(&zip, chunk, sizeof(chunk));
        if (got == 0) {
          break;
        }
        total += got;
        if (total > (1u << 22)) {
          break;
        }
      }
      mz_zip_reader_entry_close(&zip);
    }
  }
  mz_zip_reader_end(&zip);
  return 0;
}

static int run_inflate(const uint8_t* data, size_t size) {
  unsigned char* out = (unsigned char*)malloc(OUT_CAP);
  if (!out) {
    return 0;
  }
  size_t out_len = OUT_CAP;
  mz_uncompress(out, &out_len, data, size);
  free(out);
  return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 131072) {
    return 0;
  }
  if (size >= 4 && data[0] == 'P' && data[1] == 'K' &&
      data[2] == 0x03 && data[3] == 0x04) {
    return run_zip(data, size);
  }
  return run_inflate(data, size);
}
