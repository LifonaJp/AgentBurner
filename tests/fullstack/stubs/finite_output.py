#!/usr/bin/env python3
"""Finite-output stub: writes an exact number of bytes, then exits 0.

Usage: finite_output.py [stdout_bytes] [stderr_bytes]
Used to verify save-cap truncation accounting exactly.
"""
import os
import sys


def write_all(fd: int, n: int, byte: bytes) -> None:
    block = byte * 65536
    while n > 0:
        part = block[: min(n, len(block))]
        os.write(fd, part)
        n -= len(part)


def main() -> int:
    out_n = int(sys.argv[1]) if len(sys.argv) > 1 else 100000
    err_n = int(sys.argv[2]) if len(sys.argv) > 2 else 0
    write_all(1, out_n, b"o")
    write_all(2, err_n, b"e")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
