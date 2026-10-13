// pugixml parse+walk+XPath fuzz harness (holdout track, M3).
// Parses an arbitrary XML buffer with the full parse options, walks the
// DOM forcing text and attribute VALUE reads, then runs a fixed set of
// XPath queries against the parsed tree so the XPath engine (compile +
// evaluate + node set) is exercised on attacker-controlled XML shapes.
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
    // XPath faces: compile once per input, evaluate over the tree.
    static const char* const queries[] = {
        "//*", "//@*", "//text()", "//node()", "//*[text()]",
        "//*[normalize-space()!='']", "count(//*)", "//*[self::a or self::b]",
    };
    for (const char* q : queries) {
      try {
        pugi::xpath_query query(q);
        pugi::xpath_node_set set = query.evaluate_node_set(doc);
        (void)set.empty();
        (void)query.evaluate_boolean(doc);
      } catch (const pugi::xpath_exception&) {
        // invalid XPath for this tree shape: not a crash
      }
    }
  }
  free(buf);
  return 0;
}
