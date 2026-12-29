#!/usr/bin/env python3
"""Environment-failure stub: execution substrate is broken (exit 2).

Emits a marker on stderr.  The adapter only maps this to
environment_failure when the marker (or exit code) is configured in
harness.environment_failure_marker / environment_failure_exit_codes;
otherwise the Runner decides from the exit code / output.
"""
import sys


def main() -> int:
    sys.stdin.read()
    print("ENVIRONMENT_FAILURE: tool substrate unavailable", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
