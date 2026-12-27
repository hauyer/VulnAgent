set pagination off
set confirm off
set breakpoint pending on

break archive_set_error
commands
  silent
  printf "SET_ERROR\n"
  x/s $rdx
  bt 8
  continue
end

break src_fuzzer.c:26
commands
  silent
  printf "OPEN_STATUS\n"
  continue
end

break src_fuzzer.c:36
commands
  silent
  printf "NEXT_HEADER\n"
  continue
end

run
