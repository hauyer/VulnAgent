set pagination off
set confirm off
set breakpoint pending on
set print elements 0

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4074
commands
silent
printf "AT4074 nc=%lu ni=%lu no=%lu pkr=%lu\n", (unsigned long)folder->numCoders, (unsigned long)folder->numInStreams, (unsigned long)folder->numOutStreams, (unsigned long)zip->pack_stream_remaining
if folder->numCoders >= 4
printf "AT4074 c0=%lld c1=%lld c2=%lld c3=%lld\n", (long long)folder->coders[0].codec, (long long)folder->coders[1].codec, (long long)folder->coders[2].codec, (long long)folder->coders[3].codec
end
if folder->numBindPairs > 0
printf "AT4074 b0in=%lu\n", (unsigned long)folder->bindPairs[0].inIndex
end
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4114
commands
silent
printf "HIT4114_UNSUPPORTED_FORM\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4124
commands
silent
printf "AT4124_TYPE0_CHECK\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4129
commands
silent
printf "HIT4129_UNEXPECTED_FORM\n"
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:4980
commands
silent
printf "AT4980 odd_size=%lu outPos=%lu outSize=%lu\n", (unsigned long)zip->odd_bcj_size, (unsigned long)outPos, (unsigned long)outSize
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:5056
commands
silent
printf "AT5056 odd_save outPos=%lu outSize=%lu\n", (unsigned long)outPos, (unsigned long)outSize
continue
end

break /tmp/vulnagent-build/src-full/libarchive/archive_read_support_format_7zip.c:1758
commands
silent
printf "HIT1758_ODD_COPY\n"
continue
end

run
