set pagination off
set confirm off
set breakpoint pending on

break src_fuzzer.c:26
commands
  silent
  printf "OPEN_STATUS=%d\n", open_status
  continue
end

break src_fuzzer.c:36
commands
  silent
  printf "NEXT_HEADER status=%d entries=%u\n", status, entries
  continue
end

break src_fuzzer.c:40
commands
  silent
  printf "READ_DATA count=%ld total_before=%zu\n", count, total_output
  continue
end

break archive_set_error
commands
  silent
  printf "SET_ERROR errno=%d fmt=", error_number
  x/s $rdx
  bt 6
  continue
end

run
