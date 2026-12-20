#!/usr/bin/env python3
"""Check the installed terminal protocol without a provider account or live firewall."""

import fcntl
import os
from pathlib import Path
import pty
import select
import struct
import subprocess
import tempfile
import termios
import time

BASE = Path(__file__).resolve().parents[1]


def control_terminal():
    os.setsid()
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)


def expect(master, marker):
    start = time.monotonic()
    received = bytearray()
    while marker not in received:
        remaining = 2 - (time.monotonic() - start)
        if remaining <= 0 or not select.select([master], [], [], remaining)[0]:
            raise TimeoutError(f"No response for {marker!r} within two seconds")
        received.extend(os.read(master, 65536))
        if b"\x1b]11;?" in received or b"\x1b[6n" in received:
            raise RuntimeError("Unexpected terminal query in guided setup")
    return time.monotonic() - start


def check(path):
    master, slave = pty.openpty()
    try:
        fcntl.ioctl(slave, termios.TIOCSWINSZ, struct.pack("HHHH", 24, 80, 0, 0))
        env = dict(os.environ, TERM="xterm-256color")
        for key in ("COLORFGBG", "NO_COLOR"):
            env.pop(key, None)
        proc = subprocess.Popen(
            [BASE / "bin/en-horatius-tui", "--setup", path],
            stdin=slave, stdout=subprocess.PIPE, stderr=slave,
            env=env, preexec_fn=control_terminal,
        )
        try:
            expect(master, b"Welcome to Horatius")
            os.write(master, b"\r")
            delay = expect(master, b"Monitor only")
            os.write(master, b"\r")
            expect(master, b"Extended inbound blocklist")
            os.write(master, b"\r")
            expect(master, b"HTTP & HTTPS")
            os.write(master, b"4")
            expect(master, b"Choose TCP and UDP")
            os.write(master, b"\r")
            expect(master, b"Separate ports")
            os.write(master, b"\x03")
            output, _ = proc.communicate(timeout=3)
            if output or proc.returncode == 0:
                raise RuntimeError("Cancelled wizard returned an approval plan")
            print(f"PASS one Enter in {delay * 1000:.1f} ms, custom ports and cancellation")
        finally:
            if proc.poll() is None:
                proc.kill()
                proc.wait()
    finally:
        os.close(master)
        os.close(slave)


def main():
    if os.geteuid() == 0:
        raise SystemExit("Run this check as an ordinary user.")
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / "test.conf"
        path.write_bytes(subprocess.check_output([BASE / "bin/en-horatiusctl", "defaults"]))
        check(path)


if __name__ == "__main__":
    main()
