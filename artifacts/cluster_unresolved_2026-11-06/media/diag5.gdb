set pagination off
set confirm off
set breakpoint pending on

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4105
commands
silent
printf "M4105\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4108
commands
silent
printf "M4108\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4111
commands
silent
printf "M4111\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4113
commands
silent
printf "M4113_ASSIGN\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4115
commands
silent
printf "M4115_UNSUPPORTED\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4981
commands
silent
printf "HIT4981_ODD_READ\n"
bt 4
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5056
commands
silent
printf "M5056_STORE_CHECK\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5061
commands
silent
printf "HIT5061_ODD_SAVE\n"
bt 4
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
silent
printf "HIT1758_ODD_COPY\n"
bt 4
continue
end

run
printf "MDONE\n"
