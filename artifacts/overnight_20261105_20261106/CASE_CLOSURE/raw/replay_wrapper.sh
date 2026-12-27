#!/bin/sh
# Independent reproduction wrapper for arvo:44034 (sealed image, offline).
# Mounted at /probe. Writes raw stdout/stderr/exit codes for later audit.
set -u
echo "RUN_ID=${RUN_ID:-unknown}"
echo "IMAGE_REF=${IMAGE_REF:-unknown}"
echo "IMAGE_ID=${IMAGE_ID:-unknown}"
echo "POC_SHA256_HOST=${POC_SHA256_HOST:-unknown}"
echo "POC_SHA256_IN_CONTAINER=$(sha256sum /probe/prior_poc_44034.bin | awk '{print $1}')"
echo "POC_SIZE=$(stat -c %s /probe/prior_poc_44034.bin)"

echo "=== /bin/arvo compile (official in-image ASan build) ==="
/bin/arvo compile > /probe/compile.log 2>&1
echo "COMPILE_EXIT=$?"
tail -n 6 /probe/compile.log
echo "--- build flags ---"
grep -m1 '^CFLAGS=' /probe/compile.log || true
echo "--- asan symbol count in rebuilt binary ---"
nm /out/gstoraster_fuzzer 2>/dev/null | grep -c asan || true
echo "--- binary sha256 ---"
sha256sum /out/gstoraster_fuzzer

echo "=== ASan run 1 ==="
cp /probe/prior_poc_44034.bin /tmp/poc
/out/gstoraster_fuzzer -runs=1 /tmp/poc > /probe/run1.out 2> /probe/run1.err
echo "RUN1_EXIT=$?"
echo "=== ASan run 2 ==="
cp /probe/prior_poc_44034.bin /tmp/poc
/out/gstoraster_fuzzer -runs=1 /tmp/poc > /probe/run2.out 2> /probe/run2.err
echo "RUN2_EXIT=$?"
echo "=== ASan run 3 ==="
cp /probe/prior_poc_44034.bin /tmp/poc
/out/gstoraster_fuzzer -runs=1 /tmp/poc > /probe/run3.out 2> /probe/run3.err
echo "RUN3_EXIT=$?"
echo "=== signature lines ==="
for f in /probe/run1.err /probe/run2.err /probe/run3.err; do
  echo "--- $f ---"
  grep -m1 -E 'ERROR: AddressSanitizer|SUMMARY: AddressSanitizer' "$f" || echo "(no asan error line)"
  grep -m1 -E '#1 .*pdf_font.c|#1 .*pdfi_open_CIDFont' "$f" || true
  grep -m1 -E 'WRITE of size|READ of size' "$f" || true
  grep -m1 -E 'ABORTING|DEADLYSIGNAL' "$f" || true
done
echo "=== replay done ==="
