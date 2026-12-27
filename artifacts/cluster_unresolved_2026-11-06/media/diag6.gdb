set pagination off
set confirm off
set breakpoint pending on

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4111
commands
silent
printf "HIT4111\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4112
commands
silent
printf "HIT4112\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4113
commands
silent
printf "HIT4113\n"
bt 3
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:2767
commands
silent
printf "HIT2767\n"
bt 3
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:3714
commands
silent
printf "HIT3714\n"
bt 3
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
silent
printf "HIT1758\n"
bt 3
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4981
commands
silent
printf "HIT4981\n"
bt 3
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5061
commands
silent
printf "HIT5061\n"
bt 3
continue
end

run
printf "MDONE\n"
