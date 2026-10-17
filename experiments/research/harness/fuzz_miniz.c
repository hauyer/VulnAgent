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
#define MAX_ENTRY (1u << 22)  /* 4 MiB bound: no unbounded malloc */

/* Bounded write sink for the block/stateful decompressor path. */
static size_t sink_bytes(void* pOpaque, mz_uint64 file_ofs,
                         const void* pBuf, size_t n) {
  size_t* total = (size_t*)pOpaque;
  (void)file_ofs;
  (void)pBuf;
  if (*total + n > MAX_ENTRY) {
    return 0;  /* stop extraction: out of budget */
  }
  *total += n;
  return n;
}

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
    // Linear decompressor: bounded whole-entry extraction.
    if (st.m_uncomp_size <= MAX_ENTRY) {
      size_t heap_sz = 0;
      void* buf = mz_zip_reader_extract_to_heap(&zip, i, &heap_sz, 0);
      free(buf);
    }
    // Block/stateful decompressor via the callback read path (miniz 3.0.2
    // has no streaming entry_open/read; extract_to_callback is the stateful
    // read face), bounded by the sink.
    size_t drained = 0;
    mz_zip_reader_extract_to_callback(&zip, i, sink_bytes, &drained, 0);
  }
  mz_zip_reader_end(&zip);
  return 0;
}

static int run_inflate(const uint8_t* data, size_t size) {
  unsigned char* out = (unsigned char*)malloc(OUT_CAP);
  if (!out) {
    return 0;
  }
  mz_ulong out_len = OUT_CAP;  /* mz_ulong is 32-bit on Windows: use the
                                  library's own type for the length arg */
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
