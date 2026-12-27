// Generic XML-parser libFuzzer harness for tinyxml2.
// Deliberately contains NO vulnerability clues: it feeds the parser the
// fuzzer bytes, walks the document AND materializes every node/attribute
// value. tinyxml2 resolves character/entity references lazily in
// StrPair::GetStr — a harness that only walks the tree without reading
// values would never exercise the deep parsing paths (this is the
// documented harness-design lesson recorded in the M2 log).
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <vector>
#include "tinyxml2.h"

namespace {

void walk(const tinyxml2::XMLNode* node) {
    while (node) {
        // Force lazy content materialization (entity/char refs resolved).
        (void)node->Value();
        if (const tinyxml2::XMLElement* el = node->ToElement()) {
            for (const tinyxml2::XMLAttribute* attr = el->FirstAttribute();
                 attr; attr = attr->Next()) {
                (void)attr->Value();
            }
        }
        walk(node->FirstChild());
        node = node->NextSibling();
    }
}

}  // namespace

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    std::vector<char> buf(size + 1);
    if (size) {
        memcpy(buf.data(), data, size);
    }
    buf[size] = 0;

    tinyxml2::XMLDocument doc;
    doc.Parse(buf.data(), size);
    walk(doc.FirstChild());
    return 0;
}
