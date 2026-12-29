#!/usr/bin/env python3
"""Long-running stub: sleeps until killed.

Options:
  --ignore-term     ignore SIGTERM (forces the adapter's forced kill)
  --spawn-child     spawn a child in the same process group that writes
                    its pid to child.pid in the cwd (group-kill check)
  --seconds N       sleep duration (default 60)
"""
import os
import signal
import subprocess
import sys
import time


def main() -> int:
    args = sys.argv[1:]
    if "--ignore-term" in args:
        signal.signal(signal.SIGTERM, signal.SIG_IGN)
    seconds = 60.0
    if "--seconds" in args:
        seconds = float(args[args.index("--seconds") + 1])
    if "--spawn-child" in args:
        child = subprocess.Popen(
            [sys.executable, "-c", "import time; time.sleep(60)"])
        with open("child.pid", "w", encoding="utf-8") as fh:
            fh.write(str(child.pid))
    print("started", flush=True)
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        time.sleep(0.05)
    print("finished")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
