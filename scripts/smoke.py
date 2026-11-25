"""Run on a Linux tracing host: sudo python3 scripts/smoke.py ./monitor"""

import json
import os
import select
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def smoke(binary):
    with tempfile.TemporaryDirectory() as tmp, tempfile.TemporaryFile() as events:
        command = Path(tmp) / "exec-smoke"
        command.symlink_to("/bin/true")
        with subprocess.Popen(
            [binary, "--format", "jsonl"], stdout=events, stderr=subprocess.PIPE
        ) as monitor:
            try:
                if not select.select([monitor.stderr], [], [], 15)[0]:
                    raise TimeoutError("waiting for monitor readiness")
                status = monitor.stderr.readline().decode()
                if "program running" not in status:
                    raise RuntimeError(status or "monitor exited before attach")
                with subprocess.Popen([command]) as child:
                    assert child.wait(timeout=5) == 0
                # pread does not disturb the monitor's write offset.
                offset, pending, seen = 0, b"", set()
                start = time.monotonic()
                while time.monotonic() - start < 5:
                    chunk = os.pread(events.fileno(), 65536, offset)
                    offset += len(chunk)
                    if not chunk:
                        time.sleep(0.02)
                        continue
                    *lines, pending = (pending + chunk).split(b"\n")
                    for line in lines:
                        record = json.loads(line)
                        if record.get("pid") == child.pid:
                            if record["type"] == "enter" and record["command"] == str(
                                command
                            ):
                                seen.add("enter")
                            if record["type"] == "exit" and record["retval"] == 0:
                                seen.add("exit")
                    if seen == {"enter", "exit"}:
                        break
                else:
                    raise RuntimeError(f"missing execve records: observed {seen}")
            finally:
                monitor.terminate()
                try:
                    monitor.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    monitor.kill()
                    raise
            if monitor.returncode:
                raise RuntimeError(f"monitor exited with status {monitor.returncode}")


if __name__ == "__main__":
    smoke(sys.argv[1])
