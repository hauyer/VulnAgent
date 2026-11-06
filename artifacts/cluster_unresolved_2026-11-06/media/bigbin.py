#!/usr/bin/env python3
import os
N = 300000
out = bytearray()
i = 0
while len(out) < N:
    if i % 16 == 0:
        out += b'\xE8' + bytes([(i * 7) & 0xFF, (i >> 8) & 0xFF, 0x00, 0x00])
        i += 5
    elif i % 16 == 5:
        out += b'\xE9' + bytes([(i * 11) & 0xFF, (i >> 8) & 0xFF, 0x00, 0x00])
        i += 5
    else:
        out += bytes([(i * 37 + 11) & 0xFF])
        i += 1
out = out[:N]
open('/media/p7corpus/big.bin', 'wb').write(out)
print('wrote', len(out))
