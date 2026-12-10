"""Pinned RX-record parsing and owned-child cleanup for the public flash runner."""

from __future__ import annotations

import os
import re
import signal
import subprocess
import time
from pathlib import Path

ANSI_RE = re.compile(r"\x1b\[[0-?]*[ -/]*[@-~]")
RX_ERROR_PATTERNS = (
    re.compile(rb"#ERR\b", re.IGNORECASE),
    re.compile(rb"ERROR writing image", re.IGNORECASE),
    re.compile(rb"INVALID CRC\s+0x", re.IGNORECASE),
    re.compile(rb"ERROR:\s*INVALID FIRMWARE TYPE", re.IGNORECASE),
    re.compile(rb"Error:\s*invalid", re.IGNORECASE),
)


class FlashProtocolError(RuntimeError):
    """The runner could not prove complete cleanup of its child group."""


def received_payload(line: bytes) -> bytes:
    """Decode one exact GCFFlasher RX record and its known UI prefixes."""
    clean = ANSI_RE.sub("", line.decode("utf-8", errors="strict")).rstrip("\r")
    record = r"recv:[ \t]*([0-9a-fA-F]+)[ \t]+\(([0-9]+)\)"
    progress = r" {0,3}(?:0|[1-9][0-9]?|100)% uploading [▓░]+ *"
    prefixes = ("", "send: ")
    patterns = [prefix + record for prefix in prefixes]
    patterns += [progress + prefix + record for prefix in prefixes]
    match = next((re.fullmatch(pattern, clean) for pattern in patterns
                  if re.fullmatch(pattern, clean)), None)
    if not match or len(match.group(1)) % 2:
        raise ValueError("malformed recv record")
    progress_match = re.match(progress, clean)
    if progress_match and len(progress_match.group(0)) > 82:
        raise ValueError("progress prefix exceeds producer width")
    payload = bytes.fromhex(match.group(1))
    if len(payload) != int(match.group(2)):
        raise ValueError("recv byte count mismatch")
    return payload


def _process_table() -> dict[int, tuple[int, str, int]]:
    found: dict[int, tuple[int, str, int]] = {}
    try:
        entries = Path("/proc").iterdir()
    except OSError as exc:
        raise FlashProtocolError(f"cannot verify owned process group: {exc}") from exc
    for entry in entries:
        if not entry.name.isdigit():
            continue
        try:
            stat_text = (entry / "stat").read_text()
            fields = stat_text[stat_text.rfind(")") + 2:].split()
            # Fields begin with state, ppid, pgrp, session.
            found[int(entry.name)] = (int(fields[1]), fields[0], int(fields[3]))
        except (FileNotFoundError, ProcessLookupError):
            continue
        except (OSError, ValueError, IndexError) as exc:
            raise FlashProtocolError(f"cannot verify process {entry.name}: {exc}") from exc
    return found


def _owned_processes(root: int, baseline_children: set[int]) -> dict[int, str]:
    table = _process_table()
    owned = {root}
    changed = True
    while changed:
        changed = False
        for pid, (parent, _state, _session) in table.items():
            if pid not in owned and (parent in owned or
                                     (parent == os.getpid() and pid not in baseline_children)):
                owned.add(pid)
                changed = True
    return {pid: table[pid][1] for pid in owned if pid in table}


def current_child_pids() -> set[int]:
    return {pid for pid, (parent, _state, _session) in _process_table().items()
            if parent == os.getpid()}


def stop_owned_group(proc: subprocess.Popen[bytes], grace: float = 1.0,
                     baseline_children: set[int] | None = None) -> bool:
    """Stop the uploader and all descendants, including children that call setsid()."""
    pgid = proc.pid
    baseline_children = baseline_children or set()
    try:
        os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
    except ChildProcessError:
        return False
    try:
        try:
            os.killpg(pgid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        for pid in _owned_processes(proc.pid, baseline_children):
            if pid != proc.pid:
                try:
                    os.kill(pid, signal.SIGTERM)
                except ProcessLookupError:
                    pass
        deadline = time.monotonic() + grace
        while time.monotonic() < deadline:
            live = {pid for pid, state in _owned_processes(proc.pid, baseline_children).items()
                    if state != "Z"}
            if not live:
                break
            time.sleep(0.01)
    finally:
        try:
            try:
                os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            except ChildProcessError as exc:
                raise FlashProtocolError("owned reservation lost; survivors possible") from exc
            try:
                os.killpg(pgid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            for pid in _owned_processes(proc.pid, baseline_children):
                if pid != proc.pid:
                    try:
                        os.kill(pid, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        finally:
            try:
                proc.wait(timeout=grace)
            except subprocess.TimeoutExpired as exc:
                raise FlashProtocolError("owned leader did not reap; survivors possible") from exc
            deadline = time.monotonic() + grace
            while True:
                owned = _owned_processes(proc.pid, baseline_children)
                live = {pid for pid, state in owned.items() if state != "Z"}
                for pid in owned:
                    if pid == proc.pid:
                        continue
                    try:
                        os.waitpid(pid, os.WNOHANG)
                    except ChildProcessError:
                        pass
                if not live:
                    break
                if time.monotonic() >= deadline:
                    raise FlashProtocolError("owned process tree did not reap; survivors possible")
                time.sleep(0.01)
    return not any(state != "Z" for state in _owned_processes(proc.pid, baseline_children).values())
