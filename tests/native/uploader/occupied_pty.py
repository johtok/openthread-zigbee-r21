#!/usr/bin/env python3
"""Verify the compiled GCFFlasher emits no UART bytes before opened-tty auth."""

import os
import selectors
import subprocess
import sys
import time
import tty


def main() -> None:
    if len(sys.argv) != 3:
        raise SystemExit("usage: occupied_pty.py GCFFlasher fixture.GCF")
    master, slave = os.openpty()
    tty.setraw(slave)
    path = os.ttyname(slave)
    child = subprocess.Popen(
        [
            sys.argv[1],
            "-d",
            path,
            "-b",
            "115200",
            "-t",
            "180",
            "-x",
            "1",
            "-f",
            sys.argv[2],
        ],
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        close_fds=True,
    )
    try:
        selector = selectors.DefaultSelector()
        selector.register(child.stdout, selectors.EVENT_READ)
        deadline = time.monotonic() + 5
        transcript = bytearray()
        while time.monotonic() < deadline:
            ready = selector.select(max(0, deadline - time.monotonic()))
            if not ready:
                break
            chunk = os.read(child.stdout.fileno(), 4096)
            if not chunk:
                break
            transcript.extend(chunk)
            if b"UPLOAD_GATE_DEVICE:" in transcript:
                break
        selector.close()
        if b"UPLOAD_GATE_DEVICE:" not in transcript:
            raise AssertionError(
                f"compiled uploader did not reach opened-tty gate: {transcript!r}"
            )
        if child.poll() is not None:
            raise AssertionError(
                "compiled uploader did not remain blocked awaiting authorization"
            )
        selector = selectors.DefaultSelector()
        selector.register(master, selectors.EVENT_READ)
        if selector.select(0.25):
            payload = os.read(master, 4096)
            if payload:
                raise AssertionError(
                    f"unauthorized uploader wrote UART bytes: {payload.hex()}"
                )
        selector.close()
        print(
            "PASS compiled uploader waits for opened-tty authorization with an existing slave owner and emits no UART bytes"
        )
    finally:
        child.terminate()
        try:
            child.wait(timeout=2)
        except subprocess.TimeoutExpired:
            child.kill()
            child.wait(timeout=2)
        os.close(slave)
        os.close(master)


if __name__ == "__main__":
    main()
