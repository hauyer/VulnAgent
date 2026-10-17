// Stage A3: structure-preserving JSON custom mutator (libFuzzer).
//
// Port of src/vulnagent/research/structure_mutator.py. Instead of libFuzzer's
// blind byte mutation (which splices brackets/quotes and yields mostly
// unparseable inputs), this mutator edits a *valid* JSON document and keeps the
// result syntactically valid:
//
//   1. string-internal edit  -- edit one char INSIDE a "..." literal, never
//      touching the surrounding quotes.
//   2. duplicate-subtree      -- copy a balanced {...}/[...] block and append
//      it inside an existing array.
//
// Both operations are bracket/quote aware (see find_matching / skip_string).
// The mutator is linked into the fuzz target by listing this .cpp in
// compile_build(extra_sources=[...]); libFuzzer then calls it automatically.
//
// ISOLATION: edits generic JSON structure only; no target names / CVE ids.

#include <stdint.h>
#include <stddef.h>
#include <string.h>

namespace {

uint64_t g_rng = 0x9E3779B97F4A7C15ULL;

inline void rng_seed(unsigned int s) {
  g_rng = s ? (uint64_t)s : 0x9E3779B97F4A7C15ULL;
}
inline uint64_t rng_next() {
  g_rng ^= g_rng << 13;
  g_rng ^= g_rng >> 7;
  g_rng ^= g_rng << 17;
  return g_rng;
}
inline int rng_below(int n) { return n > 0 ? (int)(rng_next() % (uint64_t)n) : 0; }

// Advance past a "..." literal; i points at the opening quote. Returns index
// just past the closing quote, or n if unterminated.
int skip_string(const char* s, int i, int n) {
  i++;
  while (i < n) {
    if (s[i] == '\\') { i += 2; continue; }
    if (s[i] == '"') return i + 1;
    i++;
  }
  return n;
}

// s[open] is '{' or '['; return index of the matching close, or -1.
int find_matching(const char* s, int open, int n) {
  char close = s[open] == '{' ? '}' : ']';
  int depth = 0;
  int i = open;
  while (i < n) {
    if (s[i] == '"') { i = skip_string(s, i, n); continue; }
    if (s[i] == s[open]) depth++;
    else if (s[i] == close) {
      depth--;
      if (depth == 0) return i;
    }
    i++;
  }
  return -1;
}

}  // namespace

// libFuzzer calls this instead of its default mutator when it is linked in.
// Must return the new size (<= MaxSize).
extern "C" size_t LLVMFuzzerCustomMutator(uint8_t* data, size_t size,
                                          size_t max_size, unsigned int seed) {
  rng_seed(seed);
  if (size == 0 || size > max_size) return size;

  // We mutate in a scratch buffer so we never overrun the caller's buffer
  // while growing; max_size is the upper bound libFuzzer gives us.
  static thread_local char buf[1 << 16];
  if (max_size > sizeof(buf)) max_size = sizeof(buf);
  memcpy(buf, data, size);
  int n = (int)size;

  int strategy = rng_below(2);

  if (strategy == 0) {
    // (1) Edit one char inside a random string literal.
    int nlit = 0;
    for (int i = 0; i < n; ) {
      if (buf[i] == '"') { nlit++; i = skip_string(buf, i, n); }
      else i++;
    }
    if (nlit == 0) return size;
    int pick = rng_below(nlit);
    int seen = 0;
    for (int i = 0; i < n; ) {
      if (buf[i] == '"') {
        int end = skip_string(buf, i, n);
        if (seen == pick) {
          int lo = i + 1, hi = end - 1;
          if (hi > lo) {
            int pos = lo + rng_below(hi - lo);
            buf[pos] = (char)('a' + rng_below(26));
          }
          break;
        }
        seen++;
        i = end;
      } else i++;
    }
    return (size_t)n;
  }

  // (2) Duplicate a balanced {...}/[...] block and append it inside a random
  // array: "[<block>, ...]".
  int opens[1024];
  int nopens = 0;
  for (int i = 0; i < n && nopens < 1024; i++) {
    if (buf[i] == '{' || buf[i] == '[') opens[nopens++] = i;
  }
  // Try candidates in shuffled order.
  for (int t = 0; t < nopens; t++) {
    int oi = rng_below(nopens);
    int op = opens[oi];
    int close = find_matching(buf, op, n);
    if (close <= op) continue;
    int blen = close - op + 1;
    // Find a target array.
    for (int a = 0; a < n; a++) {
      if (buf[a] != '[') continue;
      int ac = find_matching(buf, a, n);
      if (ac <= a) continue;
      // Don't insert the array into itself at the same opening slot.
      if (a + 1 <= op && op < ac) continue;
      int insert_at = a + 1;
      // New size = n + blen + (comma needed if array non-empty).
      bool nonempty = (ac > insert_at);
      int add = blen + (nonempty ? 1 : 0);
      if (n + add > (int)max_size) continue;
      // Shift tail right to make room.
      memmove(buf + insert_at + add, buf + insert_at, n - insert_at);
      memcpy(buf + insert_at, buf + op, blen);
      if (nonempty) buf[insert_at + blen] = ',';
      return (size_t)(n + add);
    }
  }
  return size;
}
