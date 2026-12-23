#!/usr/bin/env python3
"""Author a tiny 128px RGB illustration without external artwork or tools."""
from pathlib import Path
import struct
import sys
import zlib

SIZE = 128


def chunk(kind, data):
    return struct.pack(">I", len(data)) + kind + data + struct.pack(">I", zlib.crc32(kind + data))


def pixel(x, y):
    if 20 <= x < 108 and 30 <= y < 98:
        if y < 44:
            return (113, 193, 198)
        if 34 <= y - x <= 38 or (78 <= y + x <= 82 and x < 50):
            return (232, 246, 243)
        if 56 <= x < 90 and 74 <= y < 79:
            return (232, 246, 243)
        return (15, 31, 55)
    return (46, 100, 117)


rows = b"".join(b"\0" + bytes(c for x in range(SIZE) for c in pixel(x, y)) for y in range(SIZE))
data = b"\x89PNG\r\n\x1a\n" + chunk(b"IHDR", struct.pack(">IIBBBBB", SIZE, SIZE, 8, 2, 0, 0, 0))
data += chunk(b"IDAT", zlib.compress(rows, 9)) + chunk(b"IEND", b"")
Path(sys.argv[1]).write_bytes(data)
