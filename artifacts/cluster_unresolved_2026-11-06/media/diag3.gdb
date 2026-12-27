set pagination off
set confirm off
set breakpoint pending on

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4074
commands
silent
printf "M4074_FOUND_BCJ2\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4105
commands
silent
printf "M4105_FC0_C1\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4108
commands
silent
printf "M4108_FC0_C2\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4111
commands
silent
printf "M4111_FC1_C2\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4115
commands
silent
printf "M4115_UNSUPPORTED\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4124
commands
silent
printf "M4124_TYPE0\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4131
commands
silent
printf "M4131_UNEXPECTED\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4980
commands
silent
printf "M4980_ODD_LOOP\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5056
commands
silent
printf "M5056_ODD_SAVE\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
silent
printf "M1758_ODD_COPY\n"
continue
end

run
printf "MDONE\n"
