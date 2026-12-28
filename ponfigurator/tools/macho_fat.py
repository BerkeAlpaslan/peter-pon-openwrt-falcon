#!/usr/bin/env python3
# SPDX-License-Identifier: GPL-2.0-only
"""macho_fat.py OUT MACHO...: one macOS program for several processors (Apple's "universal" file), from one Mach-O file each.

The header is <mach-o/fat.h>'s: big-endian; magic 0xcafebabe, the number of parts, then for each its CPU type and subtype (the ones
of its own Mach-O header), offset, size and alignment (2^14, the page of an Apple-silicon Mac). Each part goes in byte for byte, so its own
code signature still fits. The file is read back: every part must be there unchanged. Existing OUT: replaced.
Exit 0 written · 2 a file is not a 64-bit little-endian Mach-O, or two are for one processor."""
import struct
import sys

ALIGN = 14


def main(a):
    if len(a) < 2 or a[0] in ("-h", "--help"):
        print(__doc__)
        return 0 if a and a[0] in ("-h", "--help") else 2
    out, parts = a[0], []
    for p in a[1:]:
        b = open(p, "rb").read()
        if len(b) < 32 or struct.unpack("<I", b[:4])[0] != 0xFEEDFACF:
            print("macho_fat: %s is not a 64-bit Mach-O program" % p, file=sys.stderr)
            return 2
        cpu, sub = struct.unpack("<II", b[4:12])
        if cpu in [x[0] for x in parts]:
            print("macho_fat: two programs for one processor (%s)" % p, file=sys.stderr)
            return 2
        parts.append((cpu, sub, b))
    head, body, at = struct.pack(">II", 0xCAFEBABE, len(parts)), b"", 8 + 20 * len(parts)
    where = []
    for cpu, sub, b in parts:
        off = (at + (1 << ALIGN) - 1) >> ALIGN << ALIGN
        head += struct.pack(">IIIII", cpu, sub, off, len(b), ALIGN)
        body += b"\0" * (off - at) + b
        at = off + len(b)
        where.append((off, b))
    with open(out, "wb") as f:
        f.write(head + body)
    got = open(out, "rb").read()
    if len(got) != at or any(got[o:o + len(b)] != b for o, b in where):
        print("macho_fat: %s does not read back as written" % out, file=sys.stderr)
        return 2
    print("macho_fat: %s: %d parts, %d bytes" % (out, len(parts), at))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv[1:]))
