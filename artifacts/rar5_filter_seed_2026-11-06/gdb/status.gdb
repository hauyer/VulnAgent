set pagination off
set confirm off
set breakpoint pending on

break src_fuzzer.c:26
commands
  silent
  printf "OPEN_STATUS="
  p open_status
  continue
end

break src_fuzzer.c:46
commands
  silent
  printf "FINAL entries="
  p entries
  printf "FINAL total_output="
  p total_output
  continue
end

run
