#!/usr/bin/env python3
"""E2E stub agent. Usage: e2e_agent.py <mode>

Modes: normal / task_failure / env_failure / infinite.
Preflight prompts always succeed, modelling an environment that breaks
only after preflight passes (FS 4.4).
"""
import os
import sys


def main() -> int:
    mode = sys.argv[1] if len(sys.argv) > 1 else "normal"
    prompt = sys.stdin.read()
    if "PREFLIGHT" in prompt:
        with open("preflight.txt", "w", encoding="utf-8") as fh:
            fh.write("ok")
        print("preflight ok")
        return 0
    if mode == "normal":
        with open("result.txt", "a", encoding="utf-8") as fh:
            fh.write(prompt.strip() + "\n")
        print("done")
        return 0
    if mode == "task_failure":
        print("attempted but could not solve", file=sys.stderr)
        return 3
    if mode == "env_failure":
        print("ENVIRONMENT_FAILURE: tool substrate unavailable",
              file=sys.stderr)
        return 2
    if mode == "infinite":
        chunk = b"x" * 65536 + b"\n"
        while True:
            os.write(1, chunk)
    print(f"unknown mode {mode}", file=sys.stderr)
    return 64


if __name__ == "__main__":
    raise SystemExit(main())
