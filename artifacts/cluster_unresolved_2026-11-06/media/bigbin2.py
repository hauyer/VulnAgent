#!/usr/bin/env python3
import os
pc = '/media/p7corpus'
# dense E8 pattern: every 5 bytes starts with E8 + 4 operand bytes
pat = bytearray()
for k in range(60000):
    pat += b'\xE8' + bytes([(k * 13) & 0xFF, (k * 29) & 0xFF, 0x00, 0x00])
pat = pat[:300000]
open(os.path.join(pc, 'big2.bin'), 'wb').write(pat)
print('big2', len(pat))

# BCJ(x86) sample: content whose tail has E8 within last 4 bytes so the
# x86 filter parks odd bytes across calls.
data = bytearray()
for i in range(100000):
    data += bytes([(i * 37 + 5) & 0xFF])
data[8188:8192] = b'\xE8\x11\x22\x33'
data[4090:4094] = b'\xE8\x55\x66\x77'
# put E8 in the last 4 bytes of each 65536 output chunk so x86_Convert
# has to park lookahead bytes across calls
data[65533] = 0xE8
data[65534] = 0x01
data[65535] = 0x02
data[65532] = 0xE8
data[65531] = 0x11
data[65530] = 0x22
data[-1] = 0xE8
open(os.path.join(pc, 'bcjx86.bin'), 'wb').write(bytes(data))
print('bcjx86', len(data))
