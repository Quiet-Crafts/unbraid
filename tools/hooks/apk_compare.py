#!/usr/bin/env python3
"""Is a signed APK the unsigned one plus a signature, and nothing else? python3 apk_compare.py SIGNED UNSIGNED

An APK is a ZIP file. Signing it (scheme v2) puts one block of bytes between the files and the ZIP's list of files, and
moves the list's recorded position. This refuses any other difference. It does not check whose signature it is: use
`apksigner verify --print-certs SIGNED` for that."""
import re
import struct
import sys

MAGIC = b"APK Sig Block 42"
V2, PADDING = 0x7109871A, 0x42726577


class Different(Exception):
    pass


def need(ok, why):
    if not ok:
        raise Different(why)


def parts(data):
    """(start of the list of files, start of the end record) of a plain ZIP file."""
    end = data.rfind(b"PK\x05\x06")
    need(end >= 0 and len(data) >= end + 22, "not a ZIP file")
    size, start, comment = struct.unpack_from("<IIH", data, end + 12)
    need(len(data) == end + 22 + comment, "bytes after the ZIP end record")
    need(start + size == end, "the list of files does not end at the end record")
    return start, end


def compare(signed, unsigned):
    cd, end = parts(unsigned)
    scd, send = parts(signed)
    need(unsigned[max(cd - 16, 0):cd] != MAGIC, "the unsigned file already has a signing block")
    need(not re.search(rb"META-INF/[^/]*?\.(RSA|DSA|EC|SF)", unsigned[cd:end]), "the unsigned file already has signature files")
    need(signed[:cd] == unsigned[:cd], "the files inside differ")
    need(signed[scd - 16:scd] == MAGIC, "the signed file has no signing block")
    size = struct.unpack_from("<Q", signed, scd - 24)[0]
    block = scd - size - 8
    need(size >= 24 and block >= cd, "the signing block has a wrong size")
    need(block - cd < 4096 and not any(signed[cd:block]), "more than padding before the signing block")
    need(struct.unpack_from("<Q", signed, block)[0] == size, "the signing block's two sizes differ")
    at, ids = block + 8, []
    while at < scd - 24:
        need(at + 12 <= scd - 24, "the signing block is cut short")
        length, key = struct.unpack_from("<QI", signed, at)
        need(4 <= length <= scd - 24 - at - 8, "the signing block is cut short")
        need(key != PADDING or not any(signed[at + 12:at + 8 + length]), "the signing block's padding is not empty")
        ids.append(key)
        at += 8 + length
    need(ids.count(V2) == 1 and set(ids) <= {V2, PADDING}, "the signing block holds something other than one v2 signature")
    need(signed[scd:send] == unsigned[cd:end], "the list of files differs")
    want = bytearray(unsigned[end:])
    struct.pack_into("<I", want, 16, scd)
    need(signed[send:] == bytes(want), "the ZIP end record differs")


def main(argv):
    if len(argv) != 3:
        print("usage: apk_compare.py SIGNED UNSIGNED", file=sys.stderr)
        return 2
    try:
        with open(argv[1], "rb") as s, open(argv[2], "rb") as u:
            compare(s.read(), u.read())
    except (OSError, struct.error, Different) as e:
        print(f"NOT the same app: {e}", file=sys.stderr)
        return 1
    print("Same app: the signed file is the unsigned one plus a signature.")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
