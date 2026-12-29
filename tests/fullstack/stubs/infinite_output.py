#!/usr/bin/env python3
"""Infinite-output stub: floods stdout (and some stderr) forever.

Used to verify bounded memory (queue saturation drops + counts instead of
buffering) and that stop/timeout still terminates the process group.
Usage: infinite_output.py [chunk_bytes]
"""
import os
import sys


def main() -> int:
    chunk = b"x" * (int(sys.argv[1]) if len(sys.argv) > 1 else 65536) + b"\n"
    err = b"e" * 4096 + b"\n"
    i = 0
    while True:
        os.write(1, chunk)
        i += 1
        if i % 16 == 0:
            os.write(2, err)


if __name__ == "__main__":
    raise SystemExit(main())
