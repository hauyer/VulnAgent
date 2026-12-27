/* libyaml-0.2.5 fuzz harness: yaml_parser_load (document parsing face).
 *
 * Loads a full YAML document from the fuzzer bytes; the parser input is
 * a byte buffer (not NUL-terminated), so set_input_string is used. The
 * document is deleted only on successful load, mirroring how consumer
 * code treats a failed yaml_parser_load.
 */

#include <stdint.h>
#include <stdlib.h>

#include "yaml.h"

int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
  yaml_parser_t parser;
  yaml_document_t document;

  if (!yaml_parser_initialize(&parser)) return 0;
  yaml_parser_set_input_string(&parser, data, size);
  if (yaml_parser_load(&parser, &document)) {
    yaml_document_delete(&document);
  }
  yaml_parser_delete(&parser);
  return 0;
}
