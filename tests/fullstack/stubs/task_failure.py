#!/usr/bin/env python3
"""Task-failure stub: the process runs fine but the task fails (exit 3).

A non-zero exit alone must not become an adapter error; distinguishing
task failure from environment failure is the Runner's judgement.
"""
import sys


def main() -> int:
    sys.stdin.read()
    print("attempted the task")
    print("could not solve it", file=sys.stderr)
    return 3


if __name__ == "__main__":
    raise SystemExit(main())
