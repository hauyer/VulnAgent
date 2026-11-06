set pagination off
set confirm off
set breakpoint pending on

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2035
commands
silent
printf "HIT2035_BCJ_BLOCK\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2074
commands
silent
printf "HIT2074_PARK\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
silent
printf "HIT1758\n"
bt 3
continue
end

run
printf "MDONE\n"
