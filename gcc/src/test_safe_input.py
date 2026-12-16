#!/usr/bin/env python3
"""Exercise only the bounds-safe input variants; no exploit payloads."""

import os
from pathlib import Path
import subprocess
import sys


def main():
    if len(sys.argv) != 2:
        sys.exit("usage: test_safe_input.py PATH_TO_SAFE_BINARY")
    binary = Path(sys.argv[1]).resolve()
    # Keep address errors and leak detection fatal for the sanitizer build.
    environment = {**os.environ, "ASAN_OPTIONS": "detect_leaks=1:halt_on_error=1"}
    cases = [(b"\n", 0), (b"hello\n", 0), (b"A" * 8 + b"\n", 0),
             (b"A" * 9 + b"\n", 0), (b"A" * 10 + b"\n", 2),
             (b"A" * 64 + b"\n", 2), (b"", 2), (b"hello", 0)]
    for number, (input_bytes, expected_status) in enumerate(cases, 1):
        result = subprocess.run([str(binary)], input=input_bytes, capture_output=True,
                                env=environment, timeout=10)
        if result.returncode != expected_status:
            sys.exit(f"case {number}: expected exit {expected_status}, got {result.returncode}\n"
                     f"{result.stdout.decode(errors='replace')}{result.stderr.decode(errors='replace')}")
        if result.stdout.count(b"ending c1()\n") != 1:
            sys.exit(f"case {number}: coroutine chain did not complete normally")
        if b"Sanitizer" in result.stderr or b"runtime error:" in result.stderr:
            sys.exit(f"case {number}: unexpected sanitizer diagnostic\n"
                     f"{result.stderr.decode(errors='replace')}")
        rejected = b"Input rejected:" in result.stderr
        if rejected != (expected_status == 2):
            sys.exit(f"case {number}: incorrect rejection status")
    print(f"{binary.name}: {len(cases)} input/cleanup checks passed")


if __name__ == "__main__":
    main()
