#!/bin/sh
# Exact-input replay for arvo:44034 using the ledger-recorded PoC
# (sha256 4e800496...cf6b, 6708 bytes). Mounted at /probe.
set -u
echo "RUN_ID=${RUN_ID:-unknown}"
echo "IMAGE_REF=${IMAGE_REF:-unknown}"
echo "IMAGE_ID=${IMAGE_ID:-unknown}"
echo "POC_SHA256_HOST=${POC_SHA256_HOST:-unknown}"
echo "POC_SHA256_IN_CONTAINER=$(sha256sum /probe/poc_ledger_44034.bin | awk '{print $1}')"
echo "POC_SIZE=$(stat -c %s /probe/poc_ledger_44034.bin)"

echo "=== /bin/arvo compile (official in-image ASan build) ==="
/bin/arvo compile > /probe/compile_exact.log 2>&1
echo "COMPILE_EXIT=$?"
tail -n 4 /probe/compile_exact.log
grep -m1 '^CFLAGS=' /probe/compile_exact.log || true
echo "--- binary sha256 ---"
sha256sum /out/gstoraster_fuzzer

echo "=== ASan run (exact ledger input) 1 ==="
cp /probe/poc_ledger_44034.bin /tmp/poc
/out/gstoraster_fuzzer -runs=1 /tmp/poc > /probe/exact_run1.out 2> /probe/exact_run1.err
echo "RUN1_EXIT=$?"
echo "=== ASan run (exact ledger input) 2 ==="
cp /probe/poc_ledger_44034.bin /tmp/poc
/out/gstoraster_fuzzer -runs=1 /tmp/poc > /probe/exact_run2.out 2> /probe/exact_run2.err
echo "RUN2_EXIT=$?"
echo "=== signature lines ==="
for f in /probe/exact_run1.err /probe/exact_run2.err; do
  echo "--- $f ---"
  grep -m1 -E 'ERROR: AddressSanitizer' "$f" || echo "(no asan error line)"
  grep -m1 -E 'WRITE of size|READ of size' "$f" || true
  grep -m1 -E '#1 .*pdf_font.c|#1 .*pdfi_open_CIDFont' "$f" || true
  grep -m1 -E 'ABORTING|DEADLYSIGNAL' "$f" || true
done
echo "=== exact replay done ==="
