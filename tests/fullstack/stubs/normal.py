#!/usr/bin/env python3
"""Normal stub: reads the prompt (stdin, argv, or file), does the task.

Usage: normal.py [--via stdin|argv|file] [prompt-or-path]
Writes result.txt in the cwd containing the prompt, prints a line to
stdout and a line to stderr, exits 0.  Also reports selected env vars so
tests can verify declared-only environment passing.
"""
import os
import sys


def main() -> int:
    args = sys.argv[1:]
    via = "stdin"
    if args[:1] == ["--via"]:
        via = args[1]
        args = args[2:]
    if via == "stdin":
        prompt = sys.stdin.read()
    elif via == "argv":
        prompt = args[-1] if args else ""
    elif via == "file":
        with open(args[-1], encoding="utf-8") as fh:
            prompt = fh.read()
    else:
        print(f"unknown via: {via}", file=sys.stderr)
        return 64
    with open("result.txt", "w", encoding="utf-8") as fh:
        fh.write(prompt)
    print(f"done: {prompt.strip()}")
    print(f"env STUB_DECLARED={os.environ.get('STUB_DECLARED', '<unset>')} "
          f"STUB_UNDECLARED={os.environ.get('STUB_UNDECLARED', '<unset>')} "
          f"PATH={'<set>' if 'PATH' in os.environ else '<unset>'}",
          file=sys.stderr)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
