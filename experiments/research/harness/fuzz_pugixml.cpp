// pugixml parse+walk fuzz harness (holdout track, M3).
// Parses an arbitrary XML buffer with the full parse options, then walks
// the DOM forcing text and attribute VALUE reads (pugixml resolves string
// values lazily, so a walk that never reads values exercises only a small
// part of the parser).
#include "pugixml.hpp"

#include <stdint.h>
#include <stddef.h>
#include <stdlib.h>
#include <string.h>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  if (size == 0 || size > 65536) {
    return 0;
  }
  char* buf = (char*)malloc(size + 1);
  if (!buf) {
    return 0;
  }
  memcpy(buf, data, size);
  buf[size] = '\0';

  pugi::xml_document doc;
  pugi::xml_parse_result res =
      doc.load_buffer_inplace(buf, size, pugi::parse_full, pugi::encoding_utf8);
  if (res) {
    for (pugi::xml_node n = doc.first_child(); n; n = n.next_sibling()) {
      for (pugi::xml_node c = n.first_child(); c; c = c.next_sibling()) {
        (void)c.text().get();
        for (pugi::xml_attribute a = c.first_attribute(); a;
             a = a.next_attribute()) {
          (void)a.value();
        }
      }
    }
  }
  free(buf);
  return 0;
}
