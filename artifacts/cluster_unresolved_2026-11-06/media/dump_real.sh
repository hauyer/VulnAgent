#!/bin/sh
cd /tmp/probe || exit 1
python3 -c "open('data.bin','wb').write(bytes(range(100)))"
rm -f real_copy.7z real_x86.7z
7z a -m0=COPY real_copy.7z data.bin >/dev/null
python3 /media/parse_7z.py 2>/dev/null || true
python3 - <<'EOF'
import struct
for name in ('real_copy.7z',):
    b=open('/tmp/probe/'+name,'rb').read()
    off=struct.unpack('<Q',b[12:20])[0]; sz=struct.unpack('<Q',b[20:28])[0]
    print(name,'len',len(b),'off',off,'sz',sz)
    print('hdr', b[32+off:32+off+sz].hex())
EOF
echo DUMPDONE
