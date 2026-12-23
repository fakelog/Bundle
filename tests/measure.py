"""Measure from executing the trusted fixture to the first readiness line, excluding teardown."""
import os
import statistics
import subprocess
import sys
import time

cli, path, name = sys.argv[1:]
samples = []
for _ in range(6):
    start = time.monotonic_ns()
    with subprocess.Popen([os.path.abspath(path)], stdout=subprocess.PIPE) as child:
        line = child.stdout.readline()
        elapsed = (time.monotonic_ns() - start) / 1e6
        assert line == b"READY\n" and child.wait(timeout=15) == 0
        samples.append(elapsed)
print(f"{name}: {os.stat(path).st_size} bytes, first {samples[0]:.1f} ms, "
      f"warm median {statistics.median(samples[1:]):.1f} ms (n=5)")
