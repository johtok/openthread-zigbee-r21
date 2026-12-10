#!/usr/bin/env python3
"""Pinned, local-only orchestration for the Linux ConBee II research release."""

from __future__ import annotations

import argparse
import errno
import hashlib
import json
import os
import platform
import re
import selectors
import signal
import shutil
import subprocess
import sys
import tarfile
import tempfile
import time
import tty
import urllib.request
import uuid
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CACHE = ROOT / ".cache" / "release"
KEY_OFFSET = 0x3F88
KEY_LENGTH = 16
BOOTLOADER_URL = (
    "https://raw.githubusercontent.com/dresden-elektronik/openthread-r21/"
    "f5de734b82714599ff69268a4370b7c35736182f/resultBTL.bin"
)
BOOTLOADER_SHA256 = "b020e1c9091f01b7d15bcdea2103ccb2cbf407411ae4d4b7e13d9977574b9995"
BOOTLOADER_SIZE = 20480
PUBLIC_KEY = bytes.fromhex("4335df8978198828ad2cf2446ffe01ae")
KEY_KNOWN_ANSWER = (b"ConBee I", bytes.fromhex("83535f6d22b5084f"))
OFFICIAL_RECOVERY_URL = "https://phoscon.de/downloads/openthread/firmware/conbee2/ot-rcp-cb2_0x01010700.GCF"
OFFICIAL_RECOVERY_SHA256 = "aea9310839dfb3d1b00714e6a9bb6b66f9cbf82b36674b7e49c4e26881526fb3"
OFFICIAL_RECOVERY_SIZE = 165254
SOURCE_DATE_EPOCH = 1767225600
MAX_FLASH_OUTPUT = 8 * 1024 * 1024
MAX_FLASH_LINE = 64 * 1024
MAX_FLASH_RX = 2 * 1024 * 1024
BOOTLOADER_COLDPLUG_TIMEOUT = 120

SOURCES = {
    "radio": ("https://github.com/dresden-elektronik/openthread-r21.git", "0977ee5e6eee857e8567cc02f0162461e4c6918f"),
    "gcfflasher": ("https://github.com/dresden-elektronik/gcfflasher.git", "6d07485ef5f672827988f92ba2a1b7484991f580"),
}
SUBMODULES = {
    "openthread": "8bc25042ba5cde20605eec2a329c0dff575303f4",
    "third_party/tinyusb": "5e023fa2ca4c20f06b6e0dc12f6f044a7d4e14bd",
}
TOOLCHAIN_URL = "https://developer.arm.com/-/media/Files/downloads/gnu-rm/10.3-2021.10/gcc-arm-none-eabi-10.3-2021.10-x86_64-linux.tar.bz2"
TOOLCHAIN_SHA256 = "97dbb4f019ad1650b732faffcc881689cedc14e2b7ee863d390e0a41ef16c9a3"
TOOLCHAIN_SIZE = None
BUILDER_IMAGE = "localhost/conbee2-release-builder:bookworm-20261010"
BUILDER_BASE = "debian:bookworm-slim@sha256:7c7b2c966bc9ee8cedfeef67e0e279108992c77681fa595db4a9d65c06ccc587"
BUILDER_PACKAGES = {"cmake": "3.25.1-1", "ninja-build": "1.11.1-2~deb12u1",
                    "make": "4.3-4.1", "git": "1:2.39.5-0+deb12u2",
                    "gcc": "4:12.2.0-3", "g++": "4:12.2.0-3",
                    "libc6-dev": "2.36-9+deb12u14"}
TOOLCHAIN_VERSION = "GNU Arm Embedded 10.3-2021.10 (10.3.1 20210824)"


def sha256_file(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as stream:
        for block in iter(lambda: stream.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def verify_cached_file(path: Path, sha256: str, size: int | None = None) -> Path:
    path = Path(path)
    if not path.is_file() or path.is_symlink():
        raise ValueError(f"pinned cache file is missing or not a regular file: {path}")
    actual_size = path.stat().st_size
    if size is not None and actual_size != size:
        raise ValueError(f"pinned cache size mismatch for {path}: expected {size}, got {actual_size}")
    actual_hash = sha256_file(path)
    if actual_hash != sha256:
        raise ValueError(f"pinned cache SHA256 mismatch for {path}: expected {sha256}, got {actual_hash}")
    return path


def prepare_cache() -> None:
    for path in (ROOT / ".cache", CACHE):
        if path.is_symlink():
            raise ValueError(f"release cache directory must not be a symlink: {path}")
        if path.exists() and not path.is_dir():
            raise ValueError(f"release cache path is not a directory: {path}")
        path.mkdir(exist_ok=True)


def check_cache_path(path: Path, directory: bool = False) -> None:
    path = Path(path).absolute()
    try:
        cache_relative = CACHE.absolute().relative_to((ROOT / ".cache").absolute())
        relative = path.relative_to(CACHE.absolute())
    except ValueError:
        return
    current = (ROOT / ".cache").absolute()
    components = (*cache_relative.parts, *relative.parts)
    for index, component in enumerate(components):
        current = current / component
        leaf = index == len(components) - 1
        if current.is_symlink():
            raise ValueError(f"release cache path is unsafe: {current}")
        if current.exists() and (not leaf or directory) and not current.is_dir():
            raise ValueError(f"release cache path is unsafe: {current}")
        if current.exists() and leaf and not directory and not current.is_file():
            raise ValueError(f"release cache path is unsafe: {current}")


def verify_git_tree(root: Path, revision: str, submodules: dict[str, str] | None = None) -> None:
    """Compare checkout bytes and filesystem inventory directly with pinned Git objects."""
    root = Path(root)
    if root.is_symlink() or not root.is_dir():
        raise ValueError(f"pinned source root is missing or unsafe: {root}")
    if (root / ".git").is_symlink() or not (root / ".git").exists():
        raise ValueError(f"pinned source Git metadata is missing or unsafe: {root}")
    env = {**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": os.devnull,
           "GIT_NO_REPLACE_OBJECTS": "1",
           "GIT_OPTIONAL_LOCKS": "0", "GIT_CONFIG_COUNT": "1",
           "GIT_CONFIG_KEY_0": "core.fsmonitor", "GIT_CONFIG_VALUE_0": "false"}
    def git(*args: str) -> bytes:
        return subprocess.run(["git", "-C", str(root), *args], check=True,
                              capture_output=True, env=env).stdout
    actual = git("rev-parse", "HEAD").decode().strip()
    if actual != revision:
        raise ValueError(f"pinned source revision differs: expected {revision}, got {actual}")
    records = git("ls-tree", "-rz", "-r", "--full-tree", revision).split(b"\0")
    expected_files: set[str] = set()
    gitlinks: dict[str, str] = {}
    for record in records:
        if not record:
            continue
        header, name_bytes = record.split(b"\t", 1)
        mode_bytes, object_type, oid = header.split(b" ")
        name = name_bytes.decode("utf-8", "surrogateescape")
        mode = mode_bytes.decode()
        if mode == "160000":
            gitlinks[name] = oid.decode()
            continue
        expected_files.add(name)
        path = root / name
        if path.is_symlink():
            if mode != "120000" or os.readlink(path).encode("utf-8", "surrogateescape") != git("cat-file", "blob", oid.decode()):
                raise ValueError(f"pinned source symlink differs from Git object: {name}")
        else:
            if not path.is_file() or path.read_bytes() != git("cat-file", "blob", oid.decode()):
                raise ValueError(f"pinned source file content differs from Git object: {name}")
            if (mode == "100755") != bool(path.stat().st_mode & 0o111):
                raise ValueError(f"pinned source executable mode differs from Git object: {name}")
    expected_submodules = submodules or {}
    if gitlinks != expected_submodules:
        raise ValueError(f"pinned source submodule inventory differs: {gitlinks}")
    for name, commit in expected_submodules.items():
        verify_git_tree(root / name, commit)
    actual_files: set[str] = set()
    for directory, dirs, files in os.walk(root, followlinks=False):
        current = Path(directory)
        root_relative = current.relative_to(root).parts
        if root_relative and Path(*root_relative).as_posix() in expected_submodules:
            dirs[:] = []
            continue
        symlink_dirs = [entry for entry in dirs if (current / entry).is_symlink()]
        for entry in symlink_dirs:
            actual_files.add((current / entry).relative_to(root).as_posix())
        dirs[:] = [entry for entry in dirs
                   if entry not in symlink_dirs and not (entry == ".git" and current == root)]
        for filename in files:
            path = current / filename
            relative = path.relative_to(root).as_posix()
            if filename != ".git" or current != root:
                actual_files.add(relative)
    extras = actual_files - expected_files - {f"{name}/.git" for name in expected_submodules}
    missing = expected_files - actual_files
    if extras or missing:
        raise ValueError(f"pinned source filesystem inventory differs; extra={sorted(extras)[:8]}, missing={sorted(missing)[:8]}")


def acquire(url: str, destination: Path, sha256: str, size: int | None = None) -> Path:
    """Fetch explicit input once; never replace an existing cache entry."""
    destination = Path(destination)
    check_cache_path(destination)
    if destination.exists() or destination.is_symlink():
        return verify_cached_file(destination, sha256, size)
    destination.parent.mkdir(parents=True, exist_ok=True)
    fd, temporary_name = tempfile.mkstemp(prefix=".download-", dir=destination.parent)
    temporary = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as output, urllib.request.urlopen(url, timeout=60) as response:
            shutil.copyfileobj(response, output)
            output.flush()
            os.fsync(output.fileno())
        verify_cached_file(temporary, sha256, size)
        try:
            os.link(temporary, destination)
        except FileExistsError:
            return verify_cached_file(destination, sha256, size)
        return destination
    finally:
        temporary.unlink(missing_ok=True)


def extract_public_type1_key(rom_path: Path, key_path: Path) -> bytes:
    verify_cached_file(rom_path, BOOTLOADER_SHA256, BOOTLOADER_SIZE)
    data = Path(rom_path).read_bytes()
    key = data[KEY_OFFSET:KEY_OFFSET + KEY_LENGTH]
    if key != PUBLIC_KEY:
        raise ValueError("pinned public bootloader key did not match the reviewed extraction")
    from type1_encoder import decode_block, encode_block

    plain, cipher = KEY_KNOWN_ANSWER
    if encode_block(plain) != cipher or decode_block(cipher) != plain:
        raise ValueError("encoder known-answer validation failed for extracted public key")
    # type1_encoder intentionally has a fixed key. This identity check prevents
    # packaging a source tree whose fixed parameter differs from this extraction.
    import type1_encoder
    if type1_encoder.KEY != key:
        raise ValueError("extracted public key differs from the encoder fixed parameter")
    target = Path(key_path)
    if target.exists() or target.is_symlink():
        if target.is_symlink() or not target.is_file() or target.read_bytes() != key:
            raise ValueError(f"cached key is corrupt or unsafe: {target}")
    else:
        target.parent.mkdir(parents=True, exist_ok=True)
        fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "wb") as stream:
            stream.write(key)
            stream.flush()
            os.fsync(stream.fileno())
    return key


def validate_bootprobe_provenance(image: Path, manifest: Path) -> str:
    image = Path(image)
    manifest = Path(manifest)
    if image.is_symlink() or not image.is_file():
        raise ValueError("BootProbe image must be an existing regular file")
    if manifest.is_symlink() or not manifest.is_file():
        raise ValueError("BootProbe provenance manifest must be an existing regular file")
    try:
        metadata = json.loads(manifest.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"BootProbe provenance manifest is invalid: {exc}") from exc
    if not isinstance(metadata, dict):
        raise ValueError("BootProbe provenance manifest must be a JSON object")
    digest = sha256_file(image)
    gcf = metadata.get("gcf")
    source = metadata.get("source")
    toolchain = metadata.get("toolchain")
    container = metadata.get("container")
    raw = metadata.get("raw_image")
    public_key = metadata.get("public_key")
    if not all(isinstance(item, dict) for item in (gcf, source, toolchain, container, raw, public_key)):
        raise ValueError("BootProbe provenance manifest has an invalid schema")
    expected_patch = sha256_file(ROOT / "patches/bootprobe-source.diff")
    image_id = container.get("image_id")
    if (type(metadata.get("format")) is not int or metadata.get("format") != 1
            or not isinstance(metadata.get("target"), str) or "BootProbe" not in metadata["target"]
            or gcf.get("sha256") != digest
            or gcf.get("file") != image.name
            or type(gcf.get("size")) is not int or gcf.get("size") != image.stat().st_size
            or source.get("url") != SOURCES["radio"][0]
            or source.get("commit") != SOURCES["radio"][1]
            or source.get("submodules") != SUBMODULES
            or source.get("patch_sha256") != expected_patch
            or toolchain.get("url") != TOOLCHAIN_URL
            or toolchain.get("sha256") != TOOLCHAIN_SHA256
            or toolchain.get("version") != TOOLCHAIN_VERSION
            or metadata.get("source_date_epoch") != SOURCE_DATE_EPOCH
            or container.get("base") != BUILDER_BASE
            or container.get("image") != BUILDER_IMAGE
            or not isinstance(image_id, str) or not __import__("re").fullmatch(r"sha256:[0-9a-f]{64}", image_id)
            or container.get("apt_snapshot") != "20261010T000000Z"
            or container.get("packages") != BUILDER_PACKAGES
            or container.get("containerfile_sha256") != sha256_file(ROOT / "container/Containerfile")
            or container.get("build_script_sha256") != sha256_file(ROOT / "container/build-bootprobe.sh")
            or metadata.get("encoder_sha256") != sha256_file(ROOT / "tools/type1_encoder.py")
            or public_key.get("url") != BOOTLOADER_URL
            or public_key.get("rom_sha256") != BOOTLOADER_SHA256
            or public_key.get("offset") != f"0x{KEY_OFFSET:x}"
            or public_key.get("key_sha256") != hashlib.sha256(PUBLIC_KEY).hexdigest()
            or not isinstance(raw.get("sha256"), str)
            or not __import__("re").fullmatch(r"[0-9a-f]{64}", raw["sha256"])
            or not isinstance(raw.get("file"), str)
            or raw["file"] in ("", ".", "..") or Path(raw["file"]).name != raw["file"]
            or "/" in raw["file"] or "\\" in raw["file"]
            or type(raw.get("size")) is not int or raw["size"] < 8):
        raise ValueError("BootProbe provenance manifest does not describe this image and pinned source")
    raw_path = image.parent / raw["file"]
    if (raw_path.is_symlink() or not raw_path.is_file() or raw["size"] != raw_path.stat().st_size
            or raw.get("sha256") != sha256_file(raw_path)):
        raise ValueError("BootProbe provenance raw image is missing or does not match")
    import type1_encoder
    try:
        decoded = type1_encoder.decode_type1(image.read_bytes())
    except (ValueError, TypeError) as exc:
        raise ValueError(f"BootProbe GCF is not a valid type1 package: {exc}") from exc
    if decoded != raw_path.read_bytes():
        raise ValueError("decoded BootProbe GCF payload differs from the recorded raw image")
    return digest


def validate_flash_request(
    image: Path,
    recovery: Path,
    device: str,
    confirmed_sha256: str,
    identity: dict[str, str],
    *,
    official_recovery_sha256: str = OFFICIAL_RECOVERY_SHA256,
    manifest: Path | None = None,
    require_provenance: bool = False,
    operation: str | None = None,
) -> dict[str, str]:
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise ValueError("native flashing is supported only on verified Linux x86-64")
    device_path = Path(device)
    if (not device or ".." in device_path.parts or not device_path.is_absolute()
            or not (device.startswith("/dev/serial/by-id/") or device.startswith("/dev/tty"))):
        raise ValueError("select the target explicitly by /dev/serial/by-id path or /dev/tty path")
    if not Path(image).is_file() or Path(image).is_symlink():
        raise ValueError("image must be an existing regular file")
    image_sha = sha256_file(Path(image))
    if confirmed_sha256 != image_sha:
        raise ValueError(f"image confirmation does not match exact SHA256 {image_sha}")
    if require_provenance and manifest is None:
        raise ValueError("BootProbe image provenance manifest is required")
    if manifest is not None:
        if validate_bootprobe_provenance(image, manifest) != image_sha:
            raise ValueError("BootProbe image changed during provenance validation")
    model = identity.get("SYSFS_PRODUCT") or identity.get("ID_MODEL", "").replace("_", " ").strip()
    vendor = identity.get("SYSFS_VENDOR_ID", identity.get("ID_VENDOR_ID", "")).lower()
    product_id = identity.get("SYSFS_MODEL_ID", identity.get("ID_MODEL_ID", "")).lower()
    serial = identity.get("SYSFS_SERIAL", identity.get("ID_SERIAL_SHORT", ""))
    if (vendor != "1cf1" or product_id != "0030"
            or model not in ("ConBee II", "ConBee II boot probe", "Thread RCP [ConBee II]")
            or not serial
            or (identity.get("ID_VENDOR_ID", vendor).lower() != vendor)
            or (identity.get("ID_MODEL_ID", product_id).lower() != product_id)
            or (identity.get("ID_SERIAL_SHORT", serial) != serial)):
        raise ValueError("selected device identity is not a uniquely identified Dresden Elektronik ConBee II")
    if operation == "flash-build" and model != "Thread RCP [ConBee II]":
        raise ValueError("BootProbe upload is supported only from the exact Thread RCP source identity")
    if operation not in (None, "flash-build", "flash-official"):
        raise ValueError("unsupported flash operation")
    verify_cached_file(recovery, official_recovery_sha256, OFFICIAL_RECOVERY_SIZE)
    return {"device": device, "serial": serial, "image_sha256": image_sha,
            "recovery_sha256": sha256_file(Path(recovery))}


def run_single_attempt(executable: Path, device: str, image: Path, expected_crc: int, *,
                       wait_seconds: float = 600, transfer_seconds: float = 180,
                       popen_factory=subprocess.Popen, expected_image_sha256: str | None = None,
                       before_transfer=None, evidence_root: Path | None = None,
                       task_run_id: str | None = None) -> dict[str, object]:
    """Run one patched uploader child and accept only its explicit RX CRC result."""
    executable, image = Path(executable), Path(image)
    if executable.is_symlink() or not executable.is_file() or not os.access(executable, os.X_OK):
        raise ValueError("native uploader must be a regular executable file")
    if image.is_symlink() or not image.is_file():
        raise ValueError("firmware image must be a regular file")
    if expected_crc not in range(256) or not device:
        raise ValueError("invalid selected device or expected GCF CRC")
    if not (0 < wait_seconds <= 600 and 0 < transfer_seconds <= 600):
        raise ValueError("uploader wait and transfer budgets must be within 0..600 seconds")
    from public_flash_protocol import RX_ERROR_PATTERNS, current_child_pids, received_payload, stop_owned_group
    libc_upload = __import__("ctypes").CDLL(None, use_errno=True)
    libc_upload.memfd_create.argtypes = [__import__("ctypes").c_char_p, __import__("ctypes").c_uint]
    libc_upload.memfd_create.restype = __import__("ctypes").c_int
    image_fd = libc_upload.memfd_create(b"conbee-verified-upload", 0x0001 | 0x0002)
    if image_fd < 0:
        error_number = __import__("ctypes").get_errno()
        raise OSError(error_number, os.strerror(error_number), "memfd_create")
    try:
        source_fd = os.open(image, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            if not __import__("stat").S_ISREG(os.fstat(source_fd).st_mode):
                raise ValueError("firmware image changed to a non-regular file")
            digest = hashlib.sha256()
            with os.fdopen(os.dup(source_fd), "rb") as source, os.fdopen(os.dup(image_fd), "wb") as target:
                for block in iter(lambda: source.read(1024 * 1024), b""):
                    digest.update(block)
                    target.write(block)
                target.flush()
            if expected_image_sha256 is not None and digest.hexdigest() != expected_image_sha256:
                raise ValueError("firmware image changed before immutable uploader acquisition")
        finally:
            os.close(source_fd)
        import fcntl
        fcntl.fcntl(image_fd, getattr(fcntl, "F_ADD_SEALS", 1033), 0x0008 | 0x0004 | 0x0002 | 0x0001)
    except BaseException:
        os.close(image_fd)
        raise
    command = [str(executable), "-d", device, "-b", "115200", "-t", "180", "-x", "1", "-f",
               f"/proc/self/fd/{image_fd}"]
    master, slave = os.openpty()
    proc = None
    baseline_children = current_child_pids()
    selector = None
    libc = __import__("ctypes").CDLL(None, use_errno=True)
    old_subreaper = __import__("ctypes").c_int()
    changed_subreaper = False
    started = time.monotonic()
    linebuf, rx, transfer_rx, transcript = bytearray(), bytearray(), bytearray(), bytearray()
    output_size = 0
    polling_seen = boot_seen = gate_seen = detected_seen = write_seen = malformed_rx = False
    failure = None
    gate_error = None
    cleanup_error = None
    returncode = None
    cancelled: list[int] = []
    old_handlers = {}

    def save_evidence(reason: str) -> str | None:
        if failure is None and reason == "completed":
            return None
        root = Path(evidence_root) if evidence_root is not None else ROOT / ".cache/release-evidence/fix2"
        root.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(root, 0o700)
        artifact = root / f"run-{time.time_ns()}-{uuid.uuid4().hex[:12]}.json"
        record = {"format": 1, "reason": reason, "device": device,
                  "task_run_id": task_run_id,
                  "transcript": bytes(transcript).decode("utf-8", "replace"),
                  "transcript_bytes_hex": bytes(transcript).hex(),
                  "received_bytes_hex": bytes(rx).hex(), "failure": failure,
                  "gate_error": gate_error,
                  "cleanup_error": cleanup_error,
                  "returncode": returncode}
        fd = os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as stream:
            json.dump(record, stream, sort_keys=True)
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        return str(artifact)

    def cancel_handler(signum, _frame):
        if not cancelled:
            cancelled.append(signum)

    try:
        tty.setraw(slave)
        if libc.prctl(37, __import__("ctypes").byref(old_subreaper), 0, 0, 0) != 0 or libc.prctl(36, 1, 0, 0, 0) != 0:
            raise ValueError("cannot establish Linux child-subreaper cleanup")
        changed_subreaper = True
        for sig in (signal.SIGINT, signal.SIGTERM):
            old_handlers[sig] = signal.signal(sig, cancel_handler)
        if cancelled:
            name = "SIGINT" if cancelled[0] == signal.SIGINT else "SIGTERM"
            failure = f"CANCELLED_{name}"
            evidence_path = save_evidence("cancelled-before-start")
            return {"status": "UNVERIFIED", "failure": f"CANCELLED_{name}",
                    "polling_seen": False, "bootloader_seen": False, "write_seen": False,
                    "received_crc": None, "returncode": None, "cleanup_verified": True,
                    "evidence_path": evidence_path, "duration_seconds": time.monotonic() - started}
        proc = popen_factory(command, stdin=slave, stdout=slave, stderr=slave,
                             close_fds=True, pass_fds=(image_fd,), start_new_session=True)
        os.close(image_fd)
        image_fd = -1
        os.close(slave)
        slave = -1
        os.set_blocking(master, False)
        selector = selectors.DefaultSelector()
        selector.register(master, selectors.EVENT_READ)
        wait_deadline = started + wait_seconds
        transfer_deadline = None
        while True:
            if cancelled:
                failure = "CANCELLED_SIGINT" if cancelled[0] == signal.SIGINT else "CANCELLED_SIGTERM"
                break
            now = time.monotonic()
            if not boot_seen and now >= wait_deadline:
                failure = "BOOTLOADER_TIMEOUT"
                break
            if boot_seen and now >= transfer_deadline:
                failure = "TRANSFER_TIMEOUT"
                break
            expired = os.waitid(os.P_PID, proc.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT)
            if expired is not None:
                returncode = expired.si_status if expired.si_code == os.CLD_EXITED else -expired.si_status
                try:
                    chunk = os.read(master, 65536)
                except OSError:
                    chunk = b""
                if not chunk:
                    break
            else:
                deadline = wait_deadline if transfer_deadline is None else transfer_deadline
                ready = selector.select(max(0.0, min(0.1, deadline - now)))
                if not ready:
                    continue
                try:
                    chunk = os.read(master, 65536)
                except BlockingIOError:
                    continue
                except OSError:
                    chunk = b""
                if not chunk:
                    continue
            linebuf.extend(chunk)
            if len(transcript) + len(chunk) <= MAX_FLASH_OUTPUT:
                transcript.extend(chunk)
            output_size += len(chunk)
            if output_size > MAX_FLASH_OUTPUT:
                failure = "OUTPUT_LIMIT"
                break
            if len(linebuf) > MAX_FLASH_LINE:
                failure = "LINE_LIMIT"
                break
            while b"\n" in linebuf or b"\r" in linebuf:
                boundaries = [i for i in (linebuf.find(b"\n"), linebuf.find(b"\r")) if i >= 0]
                end = min(boundaries)
                line = bytes(linebuf[:end])
                del linebuf[:end + 1]
                text = re.sub(r"\x1b\[[0-?]*[ -/]*[@-~]", "", line.decode("utf-8", "replace")).strip()
                if text == "polling for bootloader" or text.startswith("retry connect bootloader "):
                    polling_seen = True
                if text.startswith("UPLOAD_GATE_DEVICE:"):
                    match = re.fullmatch(r"UPLOAD_GATE_DEVICE:([0-9]+):([0-9]+)", text)
                    if not match or before_transfer is None:
                        failure = "IDENTITY_GATE_REQUIRED"
                        break
                    try:
                        before_transfer(int(match.group(1)), int(match.group(2)), proc.pid)
                        # Authorization may observe cancellation; never commit Y afterward.
                        if cancelled:
                            failure = ("CANCELLED_SIGINT" if cancelled[0] == signal.SIGINT
                                       else "CANCELLED_SIGTERM")
                            break
                        if os.write(master, b"Y") != 1:
                            raise OSError("authorization acknowledgement was not delivered")
                        gate_seen = True
                        if detected_seen and not boot_seen:
                            boot_seen = True
                            transfer_deadline = time.monotonic() + transfer_seconds
                    except Exception as exc:
                        failure = "DEVICE_IDENTITY_CHANGED"
                        gate_error = str(exc)
                        break
                if text == "bootloader detected" and not boot_seen:
                    detected_seen = True
                    if not gate_seen:
                        # Do not start transfer accounting before authorization.
                        continue
                    boot_seen = True
                    transfer_deadline = time.monotonic() + transfer_seconds
                if text == "firmware successful written" and boot_seen:
                    write_seen = True
                if b"recv:" in line:
                    try:
                        payload = received_payload(line.rstrip(b"\r"))
                        if len(rx) + len(payload) > MAX_FLASH_RX:
                            failure = "RX_LIMIT"
                            break
                        rx.extend(payload)
                        if boot_seen:
                            transfer_rx.extend(payload)
                    except (ValueError, UnicodeError):
                        malformed_rx = True
            if failure:
                break
            if returncode is not None and not chunk:
                break
        if linebuf and b"recv:" in linebuf:
            try:
                payload = received_payload(bytes(linebuf).rstrip(b"\r"))
                rx.extend(payload)
                if boot_seen:
                    transfer_rx.extend(payload)
            except (ValueError, UnicodeError):
                malformed_rx = True
        rx_error = any(pattern.search(bytes(rx)) for pattern in RX_ERROR_PATTERNS)
        crc_values = [int(value, 16) for value in re.findall(
            rb"(?:^|[\r\n;])#VALID CRC[ \t]+0x([0-9a-fA-F]{2})(?=[ \t;\r\n])", bytes(transfer_rx))]
        if failure is None:
            if returncode is None:
                failure = "CHILD_STATE_UNVERIFIED"
            elif returncode != 0:
                failure = "NONZERO_EXIT"
            elif not gate_seen:
                failure = "IDENTITY_GATE_MISSING"
            elif not boot_seen:
                failure = "NO_BOOTLOADER_ENTRY"
            elif rx_error:
                failure = "RX_SEMANTIC_ERROR"
            elif malformed_rx or crc_values != [expected_crc] or not write_seen:
                failure = "VALIDATION_MISSING_OR_INVALID"
        cleanup_ok = stop_owned_group(proc, baseline_children=baseline_children)
        if not cleanup_ok:
            failure = failure or "OWNED_PROCESS_REMAINS"
        evidence_path = save_evidence("failure" if failure else "completed")
        return {"status": "UPLOADER_REPORTED_SUCCESS" if failure is None else "UNVERIFIED",
                "failure": failure, "polling_seen": polling_seen, "bootloader_seen": boot_seen,
                "write_seen": write_seen, "received_crc": f"0x{crc_values[-1]:02x}" if crc_values else None,
                "returncode": proc.returncode, "cleanup_verified": cleanup_ok,
                "evidence_path": evidence_path, "gate_error": gate_error,
                "duration_seconds": time.monotonic() - started}
    except BaseException as exc:
        if proc is not None:
            try:
                stop_owned_group(proc, baseline_children=baseline_children)
            except BaseException as cleanup_exc:
                failure = "CLEANUP_FAILED"
                cleanup_error = f"{type(cleanup_exc).__name__}: {cleanup_exc}"
                try:
                    evidence_path = save_evidence("cleanup-failure")
                except OSError as evidence_exc:
                    raise RuntimeError(f"uploader cleanup failed and evidence could not be saved: {evidence_exc}") from cleanup_exc
                raise RuntimeError(f"uploader cleanup failed; retained evidence at {evidence_path}: {cleanup_error}") from cleanup_exc
        failure = failure or type(exc).__name__
        try:
            save_evidence("interrupted")
        except OSError:
            pass
        raise
    finally:
        if selector is not None:
            selector.close()
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)
        if changed_subreaper:
            libc.prctl(36, old_subreaper.value, 0, 0, 0)
        if slave >= 0:
            os.close(slave)
        if image_fd >= 0:
            os.close(image_fd)
        os.close(master)


def _identity(device: str) -> dict[str, str]:
    result = subprocess.run(
        ["udevadm", "info", "--query=property", f"--name={device}"],
        check=True, capture_output=True, text=True, timeout=5,
    )
    properties = {}
    for line in result.stdout.splitlines():
        key, separator, value = line.partition("=")
        if separator:
            properties[key] = value
    tty_name = Path(device).resolve(strict=True).name
    try:
        tty_device = (Path("/sys/class/tty") / tty_name / "device").resolve(strict=True)
    except OSError:
        return properties
    for parent in (tty_device, *tty_device.parents):
        if (parent / "idVendor").is_file() and (parent / "idProduct").is_file():
            properties["SYSFS_USB_PATH"] = str(parent)
            for sys_name, property_name in (("idVendor", "SYSFS_VENDOR_ID"),
                                            ("idProduct", "SYSFS_MODEL_ID"),
                                            ("product", "SYSFS_PRODUCT"),
                                            ("serial", "SYSFS_SERIAL")):
                try:
                    properties[property_name] = (parent / sys_name).read_text(encoding="utf-8").strip()
                except OSError:
                    if property_name in ("SYSFS_VENDOR_ID", "SYSFS_MODEL_ID", "SYSFS_SERIAL"):
                        raise ValueError(f"cannot read selected adapter sysfs identity field {sys_name}")
            break
    return properties


def _assert_no_other_tty_users(major_number: int, minor_number: int, uploader_pid: int) -> None:
    """Fail closed if procfs cannot prove that the uploader is the sole tty owner."""
    expected = (major_number, minor_number)
    try:
        processes = list(Path("/proc").iterdir())
    except OSError as exc:
        raise ValueError(f"cannot inspect process descriptors for tty ownership: {exc}") from exc
    for process in processes:
        if not process.name.isdigit() or int(process.name) == uploader_pid:
            continue
        descriptors = process / "fd"
        try:
            entries = list(descriptors.iterdir())
        except FileNotFoundError:
            continue
        except PermissionError as exc:
            raise ValueError("cannot prove tty is unoccupied with current /proc permissions") from exc
        except OSError as exc:
            raise ValueError(f"cannot inspect process {process.name} descriptors: {exc}") from exc
        for descriptor in entries:
            try:
                stat_result = descriptor.stat()
            except FileNotFoundError:
                continue
            except PermissionError as exc:
                raise ValueError("cannot prove tty is unoccupied with current /proc permissions") from exc
            except OSError as exc:
                raise ValueError(f"cannot inspect process {process.name} descriptor {descriptor.name}: {exc}") from exc
            if __import__("stat").S_ISCHR(stat_result.st_mode):
                device = (os.major(stat_result.st_rdev), os.minor(stat_result.st_rdev))
                if device == expected:
                    raise ValueError("selected serial tty is already open in another process")


BOOTLOADER_BY_ID_PREFIX = "/dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_"


def bootloader_device_for_serial(serial: str) -> str:
    if not isinstance(serial, str) or not __import__("re").fullmatch(r"[A-Za-z0-9._-]{1,64}", serial):
        raise ValueError("selected adapter has an unsafe or missing USB serial")
    return f"{BOOTLOADER_BY_ID_PREFIX}{serial}-if00"


def normalized_udev_model(identity: dict[str, str]) -> str:
    if identity.get("ID_MODEL_ENC"):
        return bytes(identity["ID_MODEL_ENC"], "ascii").decode("unicode_escape").replace("_", " ").strip()
    return identity.get("ID_MODEL", "").replace("_", " ").strip()


def verify_bootloader_target(path: str, serial: str, source_identity: dict[str, str]) -> str:
    expected = bootloader_device_for_serial(serial)
    model = source_identity.get("SYSFS_PRODUCT") or normalized_udev_model(source_identity)
    if model == "ConBee II" and path != expected:
        raise ValueError("bootloader mode requires the exact serial-bound ConBee II by-id path")
    candidate = Path(expected)
    if candidate.exists() or candidate.is_symlink():
        identity = _identity(expected)
        candidate_model = identity.get("SYSFS_PRODUCT") or normalized_udev_model(identity)
        udev_model = normalized_udev_model(identity)
        actual_serial = identity.get("SYSFS_SERIAL") or identity.get("ID_SERIAL_SHORT")
        udev_serial = identity.get("ID_SERIAL_SHORT")
        actual_vendor = (identity.get("SYSFS_VENDOR_ID") or identity.get("ID_VENDOR_ID", "")).lower()
        udev_vendor = identity.get("ID_VENDOR_ID", "").lower()
        actual_product = (identity.get("SYSFS_MODEL_ID") or identity.get("ID_MODEL_ID", "")).lower()
        udev_product = identity.get("ID_MODEL_ID", "").lower()
        sysfs_path = identity.get("SYSFS_USB_PATH")
        source_usb_path = source_identity.get("SYSFS_USB_PATH")
        if (candidate_model != "ConBee II" or actual_serial != serial
                or actual_vendor != "1cf1" or actual_product != "0030"
                or (identity.get("SYSFS_PRODUCT") and udev_model != identity["SYSFS_PRODUCT"])
                or (udev_serial is not None and udev_serial != actual_serial)
                or (udev_vendor and udev_vendor != actual_vendor)
                or (udev_product and udev_product != actual_product)
                or (sysfs_path is not None and source_usb_path is not None
                    and sysfs_path != source_usb_path)):
            raise ValueError("serial-bound bootloader path is occupied by an ambiguous USB identity")
        resolved = candidate.resolve(strict=True)
        if not candidate.is_symlink() or not __import__("stat").S_ISCHR(resolved.stat().st_mode):
            raise ValueError("serial-bound bootloader path is not a symlink to a character tty")
    return expected


def wait_for_bootloader_target(path: str, serial: str, source_identity: dict[str, str],
                               timeout: float = BOOTLOADER_COLDPLUG_TIMEOUT) -> str:
    if not 0 < timeout <= BOOTLOADER_COLDPLUG_TIMEOUT:
        raise ValueError("bootloader coldplug wait must be within 0..120 seconds")
    source_model = source_identity.get("SYSFS_PRODUCT") or normalized_udev_model(source_identity)
    expected = bootloader_device_for_serial(serial)
    if source_model == "ConBee II":
        return verify_bootloader_target(path, serial, source_identity)
    source_usb_path = source_identity.get("SYSFS_USB_PATH")
    if not source_usb_path:
        raise ValueError("selected application identity has no verifiable USB port ancestry")
    if path == expected:
        raise ValueError("application identity unexpectedly uses the bootloader path")

    cancelled: list[int] = []
    old_handlers: dict[int, object] = {}
    def cancel(signum, _frame):
        cancelled.append(signum)
    for sig in (signal.SIGINT, signal.SIGTERM):
        old_handlers[sig] = signal.signal(sig, cancel)
    deadline = time.monotonic() + timeout
    try:
        while True:
            if cancelled:
                name = "SIGINT" if cancelled[0] == signal.SIGINT else "SIGTERM"
                raise ValueError(f"bootloader coldplug wait cancelled by {name}")
            app = Path(path)
            app_present = app.exists()
            if app.is_symlink() and not app_present:
                # A stale udev link is not evidence that the adapter is still attached.
                app_present = False
            if app_present:
                current = _identity(path)
                current_serial = current.get("SYSFS_SERIAL", current.get("ID_SERIAL_SHORT"))
                current_model = current.get("SYSFS_PRODUCT") or normalized_udev_model(current)
                if (current_serial != serial or current_model != source_model
                        or current.get("SYSFS_USB_PATH") != source_usb_path):
                    raise ValueError("selected application path changed identity during bootloader coldplug wait")
            boot = Path(expected)
            if boot.exists() and not app_present:
                matches = [candidate for candidate in Path("/dev/serial/by-id").glob(f"*{serial}*")
                           if candidate.exists() or candidate.is_symlink()]
                if matches != [boot]:
                    raise ValueError("bootloader coldplug produced ambiguous same-serial by-id paths")
                target = verify_bootloader_target(path, serial, source_identity)
                boot_identity = _identity(target)
                if boot_identity.get("SYSFS_USB_PATH") != source_usb_path:
                    raise ValueError("bootloader re-enumerated on a different USB port")
                return target
            if time.monotonic() >= deadline:
                raise ValueError("timed out waiting for selected adapter to coldplug as its serial-bound bootloader")
            time.sleep(0.1)
    finally:
        for sig, handler in old_handlers.items():
            signal.signal(sig, handler)


def verify_active_bootloader(path: str, serial: str, expected_usb_path: str | None = None) -> None:
    identity = _identity(path)
    required = ("SYSFS_USB_PATH", "SYSFS_PRODUCT", "SYSFS_VENDOR_ID", "SYSFS_MODEL_ID",
                "SYSFS_SERIAL", "ID_VENDOR_ID", "ID_MODEL_ID", "ID_SERIAL_SHORT")
    if any(not identity.get(field) for field in required) or not normalized_udev_model(identity):
        raise ValueError("complete sysfs and udev identity is required before bootloader authorization")
    model = identity.get("SYSFS_PRODUCT") or normalized_udev_model(identity)
    udev_model = normalized_udev_model(identity)
    actual_serial = identity.get("SYSFS_SERIAL") or identity.get("ID_SERIAL_SHORT")
    actual_vendor = (identity.get("SYSFS_VENDOR_ID") or identity.get("ID_VENDOR_ID", "")).lower()
    actual_product = (identity.get("SYSFS_MODEL_ID") or identity.get("ID_MODEL_ID", "")).lower()
    if (model != "ConBee II"
            or actual_serial != serial
            or actual_vendor != "1cf1"
            or actual_product != "0030"
            or (identity.get("SYSFS_PRODUCT") and udev_model != identity["SYSFS_PRODUCT"])
            or (identity.get("ID_SERIAL_SHORT") and identity["ID_SERIAL_SHORT"] != actual_serial)
            or (identity.get("ID_VENDOR_ID") and identity["ID_VENDOR_ID"].lower() != actual_vendor)
            or (identity.get("ID_MODEL_ID") and identity["ID_MODEL_ID"].lower() != actual_product)
            or (expected_usb_path is not None and identity.get("SYSFS_USB_PATH") != expected_usb_path)):
        raise ValueError("re-enumerated bootloader identity does not match the selected adapter")


def verify_reenumerated_identity(serial: str, candidates: list[str],
                                 expected_usb_path: str | None = None) -> dict[str, str]:
    matches: dict[str, dict[str, str]] = {}
    for candidate in candidates:
        path = Path(candidate)
        if not (path.exists() or path.is_symlink()):
            continue
        try:
            identity = _identity(candidate)
            resolved = str(path.resolve(strict=True))
        except (OSError, subprocess.SubprocessError, ValueError):
            continue
        model = identity.get("SYSFS_PRODUCT") or normalized_udev_model(identity)
        actual_serial = identity.get("SYSFS_SERIAL") or identity.get("ID_SERIAL_SHORT")
        actual_vendor = (identity.get("SYSFS_VENDOR_ID") or identity.get("ID_VENDOR_ID", "")).lower()
        actual_product = (identity.get("SYSFS_MODEL_ID") or identity.get("ID_MODEL_ID", "")).lower()
        udev_model = normalized_udev_model(identity)
        if (actual_serial == serial and actual_vendor == "1cf1" and actual_product == "0030"
                and model in ("ConBee II", "ConBee II boot probe", "Thread RCP [ConBee II]")
                and (not identity.get("ID_SERIAL_SHORT") or identity["ID_SERIAL_SHORT"] == actual_serial)
                and (not identity.get("ID_VENDOR_ID") or identity["ID_VENDOR_ID"].lower() == actual_vendor)
                and (not identity.get("ID_MODEL_ID") or identity["ID_MODEL_ID"].lower() == actual_product)
                and (not identity.get("SYSFS_PRODUCT") or udev_model == identity["SYSFS_PRODUCT"])
                and (expected_usb_path is None or identity.get("SYSFS_USB_PATH") == expected_usb_path)):
            matches[resolved] = identity
    if len(matches) != 1:
        raise ValueError("selected ConBee did not re-enumerate uniquely with the same serial identity")
    return next(iter(matches.values()))


def wait_for_reenumerated_identity(serial: str, selected_path: str, bootloader_path: str,
                                   timeout: float = 30,
                                   expected_usb_path: str | None = None) -> dict[str, str]:
    if not 0 < timeout <= 30:
        raise ValueError("re-enumeration wait must be within 0..30 seconds")
    deadline = time.monotonic() + timeout
    while True:
        aliases = sorted(str(path) for path in Path("/dev/serial/by-id").glob(f"*{serial}*"))
        try:
            return verify_reenumerated_identity(serial, [selected_path, bootloader_path, *aliases],
                                                 expected_usb_path)
        except ValueError:
            if time.monotonic() >= deadline:
                raise
            time.sleep(0.1)


def _clone(url: str, revision: str, destination: Path) -> None:
    check_cache_path(destination, directory=True)
    if destination.is_symlink():
        raise ValueError(f"pinned source cache must not be a symlink: {destination}")
    if destination.exists():
        head = subprocess.run(["git", "-C", str(destination), "rev-parse", "HEAD"], check=True,
                              capture_output=True, text=True).stdout.strip()
        dirty = subprocess.run(["git", "-C", str(destination), "status", "--porcelain"], check=True,
                               capture_output=True, text=True).stdout
        if head != revision or dirty:
            raise ValueError(f"cached source tree differs from pin or is modified: {destination}")
        return
    destination.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run(["git", "clone", "--no-checkout", url, str(destination)], check=True)
    subprocess.run(["git", "-C", str(destination), "checkout", "--detach", revision], check=True)


def setup() -> None:
    prepare_cache()
    acquire(BOOTLOADER_URL, CACHE / "downloads/resultBTL.bin", BOOTLOADER_SHA256, BOOTLOADER_SIZE)
    acquire(OFFICIAL_RECOVERY_URL, CACHE / "fixtures/official-thread-0x01010700.GCF",
            OFFICIAL_RECOVERY_SHA256, OFFICIAL_RECOVERY_SIZE)
    acquire(TOOLCHAIN_URL, CACHE / "downloads/gcc-arm-none-eabi-10.3-2021.10.tar.bz2",
            TOOLCHAIN_SHA256, TOOLCHAIN_SIZE)
    for name, (url, revision) in SOURCES.items():
        _clone(url, revision, CACHE / "sources" / name)
    radio = CACHE / "sources/radio"
    subprocess.run(["git", "-C", str(radio), "submodule", "update", "--init", "--recursive"], check=True)
    for path, expected in SUBMODULES.items():
        actual = subprocess.run(["git", "-C", str(radio / path), "rev-parse", "HEAD"], check=True,
                                capture_output=True, text=True).stdout.strip()
        if actual != expected:
            raise ValueError(f"submodule pin mismatch for {path}: {actual}")
    verify_git_tree(radio, SOURCES["radio"][1], SUBMODULES)
    extract_public_type1_key(CACHE / "downloads/resultBTL.bin", CACHE / "public-type1.key")
    _extract_toolchain(CACHE / "downloads/gcc-arm-none-eabi-10.3-2021.10.tar.bz2")
    print(f"Pinned release inputs are ready in {CACHE}")


def _extract_toolchain(archive: Path) -> Path:
    destination = CACHE / "toolchains/gcc-arm-none-eabi-10.3-2021.10"
    verify_cached_file(archive, TOOLCHAIN_SHA256, TOOLCHAIN_SIZE)
    check_cache_path(destination, directory=True)
    destination.parent.mkdir(parents=True, exist_ok=True)
    if destination.parent.is_symlink() or destination.is_symlink():
        raise ValueError("pinned toolchain cache root must not be a symlink")

    expected = {}
    archive_hashes: dict[str, str] = {}
    hardlinks: dict[str, str] = {}
    with tarfile.open(archive, "r|bz2") as source_tar:
        for member in source_tar:
            pure = Path(member.name)
            if pure.is_absolute() or ".." in pure.parts or not pure.parts or pure.parts[0] != destination.name:
                raise ValueError("toolchain archive contains an unsafe or unexpected path")
            normalized = member.name.rstrip("/")
            if normalized in expected:
                raise ValueError("toolchain archive contains duplicate paths")
            expected[normalized] = member
            if member.isfile():
                stream = source_tar.extractfile(member)
                if stream is None:
                    raise ValueError(f"cannot read pinned toolchain member: {normalized}")
                digest = hashlib.sha256()
                for block in iter(lambda: stream.read(1024 * 1024), b""):
                    digest.update(block)
                archive_hashes[normalized] = digest.hexdigest()
            elif member.islnk():
                hardlinks[normalized] = member.linkname.rstrip("/")
            elif not (member.isdir() or member.issym()):
                raise ValueError(f"toolchain archive contains unsupported member type: {normalized}")
    unresolved = dict(hardlinks)
    while unresolved:
        resolved_names = []
        for name, target in unresolved.items():
            if target in archive_hashes:
                archive_hashes[name] = archive_hashes[target]
                resolved_names.append(name)
        if not resolved_names:
            raise ValueError(f"toolchain hardlink target is missing or cyclic: {sorted(unresolved)[:4]}")
        for name in resolved_names:
            del unresolved[name]

    def verify_tree(root: Path) -> None:
        actual: set[str] = {root.relative_to(root.parent).as_posix()}
        for directory, dirs, files in os.walk(root, followlinks=False):
            for entry in dirs + files:
                actual.add((Path(directory) / entry).relative_to(root.parent).as_posix())
        expected_paths = set(expected)
        for name in tuple(expected):
            parent = Path(name).parent
            while str(parent) != ".":
                expected_paths.add(parent.as_posix())
                parent = parent.parent
        if actual != expected_paths:
            raise ValueError("cached toolchain extraction inventory differs from pinned archive")
        expected_non_dirs = {name for name, member in expected.items() if not member.isdir()}
        actual_non_dirs = {name for name in actual if not (root.parent / name).is_dir() or (root.parent / name).is_symlink()}
        if expected_non_dirs != actual_non_dirs:
            raise ValueError("cached toolchain extraction inventory differs from pinned archive")
        for name, member in expected.items():
            target = root.parent / name
            if member.isfile() or member.islnk():
                if not target.is_file() or target.is_symlink():
                    raise ValueError(f"cached toolchain member is missing: {name}")
                if sha256_file(target) != archive_hashes[name]:
                    raise ValueError(f"cached toolchain member content differs: {name}")
                if member.isfile() and (target.stat().st_mode & 0o111) != (member.mode & 0o111):
                    raise ValueError(f"cached toolchain executable mode differs: {name}")
            elif member.issym():
                if not target.is_symlink() or os.readlink(target) != member.linkname:
                    raise ValueError(f"cached toolchain symlink differs: {name}")
            elif not member.isdir():
                raise ValueError(f"toolchain archive contains unsupported member type: {name}")
        compiler = root / "bin/arm-none-eabi-gcc"
        if not compiler.is_file() or compiler.is_symlink() or not compiler.stat().st_mode & 0o111:
            raise ValueError("pinned ARM toolchain compiler is missing or not executable")

    if destination.exists():
        if not destination.is_dir():
            raise ValueError(f"cached toolchain extraction is unsafe: {destination}")
        verify_tree(destination)
        return destination
    with tempfile.TemporaryDirectory(prefix=".toolchain-extract-", dir=destination.parent) as temp:
        stage = Path(temp)
        with tarfile.open(archive, "r:bz2") as source_tar:
            source_tar.extractall(stage, filter="data")
        staged_root = stage / destination.name
        if staged_root.is_symlink() or not staged_root.is_dir():
            raise ValueError("pinned ARM toolchain archive has no expected root directory")
        verify_tree(staged_root)
        renameat2 = getattr(__import__("ctypes").CDLL(None, use_errno=True), "renameat2", None)
        if renameat2 is None or renameat2(-100, os.fsencode(staged_root), -100,
                                         os.fsencode(destination), 1) != 0:
            err = __import__("ctypes").get_errno()
            raise OSError(err or errno.ENOSYS, "atomic no-replace toolchain publication failed", str(destination))
    return destination


def _podman_env() -> dict[str, str]:
    env = os.environ.copy()
    env.setdefault("XDG_RUNTIME_DIR", f"/run/user/{os.getuid()}")
    return env


def _build_builder_image() -> str:
    containerfile = ROOT / "container/Containerfile"
    if not shutil.which("podman"):
        raise ValueError("Podman is required for isolated firmware builds")
    iid_root = CACHE / "builder-image-ids"
    check_cache_path(iid_root, directory=True)
    iid_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    with tempfile.TemporaryDirectory(prefix="build-", dir=iid_root) as unique_context:
        iidfile = Path(unique_context) / "image-id"
        subprocess.run(["podman", "build", "--platform=linux/amd64", "--tag", BUILDER_IMAGE,
                        "--iidfile", str(iidfile), "--file", str(containerfile), str(containerfile.parent)],
                       check=True, env=_podman_env())
        image_id = iidfile.read_text(encoding="ascii").strip()
    if len(image_id) == 64 and all(character in "0123456789abcdef" for character in image_id.lower()):
        image_id = "sha256:" + image_id
    if not image_id.startswith("sha256:") or len(image_id) != 71:
        raise ValueError(f"Podman returned an invalid builder image id: {image_id}")
    return image_id


def build_native_uploader(task_run_id: str | None = None) -> Path:
    task_run_id = task_run_id or uuid.uuid4().hex
    prepare_cache()
    source = CACHE / "sources/gcfflasher"
    revision = SOURCES["gcfflasher"][1]
    verify_git_tree(source, revision)
    builder_image_id = _build_builder_image()
    patch = ROOT / "patches/g1-single-attempt-flasher.patch"
    output = None
    for index in range(1, 1000):
        candidate = CACHE / f"gcfflasher-build-{index:03d}"
        check_cache_path(candidate, directory=True)
        try:
            candidate.mkdir(mode=0o700, parents=True, exist_ok=False)
            output = candidate
            break
        except FileExistsError:
            continue
    if output is None:
        raise ValueError("too many prior GCFFlasher build output directories")
    uid = os.getuid()
    command = [
        "podman", "run", "--rm", "--platform=linux/amd64", "--network=none", "--read-only",
        "--userns=keep-id", "--user", f"{uid}:{os.getgid()}", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=128", "--memory=1g",
        "--tmpfs", "/work:rw,noexec,nosuid,size=1g,mode=1777",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m,mode=1777",
        "--mount", f"type=bind,src={source},target=/src,ro=true",
        "--mount", f"type=bind,src={patch},target=/patch/gcfflasher-single-attempt.patch,ro=true",
        "--mount", f"type=bind,src={output},target=/out,rw=true",
        builder_image_id, "bash", "/usr/local/bin/build-gcfflasher.sh",
    ]
    subprocess.run(command, check=True, env=_podman_env())
    binary = output / "GCFFlasher"
    manifest = {
        "format": 1,
        "task_run_id": task_run_id,
        "source": {"url": SOURCES["gcfflasher"][0], "commit": revision,
                   "patch_sha256": sha256_file(patch)},
        "options": {"USE_SNIFF": True, "USE_NET": False, "CMAKE_BUILD_TYPE": "Release"},
        "platform": "Linux x86_64",
        "container_image_id": builder_image_id,
        "containerfile_sha256": sha256_file(ROOT / "container/Containerfile"),
        "build_script_sha256": sha256_file(ROOT / "container/build-gcfflasher.sh"),
        "sha256": sha256_file(binary),
    }
    (output / "manifest.json").write_text(json.dumps(manifest, indent=2, sort_keys=True) + "\n")
    print(f"Native GCFFlasher built locally at {binary}")
    print(f"SHA256: {manifest['sha256']}")
    return binary


def verify_native_uploader() -> Path:
    prepare_cache()
    outputs = sorted(CACHE.glob("gcfflasher-build-[0-9][0-9][0-9]"), reverse=True)
    output = next((entry for entry in outputs if entry.is_dir() and not entry.is_symlink()
                   and (entry / "GCFFlasher").is_file()
                   and not (entry / "GCFFlasher").is_symlink()
                   and (entry / "manifest.json").is_file()
                   and not (entry / "manifest.json").is_symlink()), None)
    if output is None:
        raise ValueError("pinned native GCFFlasher build is missing; run pixi run build-uploader")
    binary = output / "GCFFlasher"
    manifest_path = output / "manifest.json"
    if not binary.stat().st_mode & 0o111:
        raise ValueError("native GCFFlasher is not executable")
    try:
        metadata = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise ValueError(f"native GCFFlasher manifest is invalid: {exc}") from exc
    if not isinstance(metadata, dict) or not isinstance(metadata.get("source"), dict):
        raise ValueError("native GCFFlasher manifest has an invalid schema")
    image_id = metadata.get("container_image_id")
    if (type(metadata.get("format")) is not int or metadata.get("format") != 1
            or metadata["source"].get("url") != SOURCES["gcfflasher"][0]
            or metadata["source"].get("commit") != SOURCES["gcfflasher"][1]
            or metadata["source"].get("patch_sha256") != sha256_file(ROOT / "patches/g1-single-attempt-flasher.patch")
            or metadata.get("sha256") != sha256_file(binary)
            or metadata.get("platform") != "Linux x86_64"
            or metadata.get("containerfile_sha256") != sha256_file(ROOT / "container/Containerfile")
            or metadata.get("build_script_sha256") != sha256_file(ROOT / "container/build-gcfflasher.sh")
            or not isinstance(image_id, str) or not __import__("re").fullmatch(r"sha256:[0-9a-f]{64}", image_id)
            or metadata.get("options") != {"USE_SNIFF": True, "USE_NET": False, "CMAKE_BUILD_TYPE": "Release"}):
        raise ValueError("native GCFFlasher provenance is incomplete or changed")
    if platform.system() != "Linux" or platform.machine() not in ("x86_64", "amd64"):
        raise ValueError("native GCFFlasher requires Linux x86-64")
    readelf = shutil.which("readelf")
    if not readelf:
        raise ValueError("readelf is required to check native GCFFlasher loader compatibility")
    try:
        program = subprocess.run([readelf, "-lW", str(binary)], check=True, capture_output=True,
                                 text=True, timeout=5).stdout
        dynamic = subprocess.run([readelf, "-dW", str(binary)], check=True, capture_output=True,
                                 text=True, timeout=5).stdout
        versions = subprocess.run([readelf, "--version-info", str(binary)], check=True,
                                  capture_output=True, text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"cannot inspect native GCFFlasher ELF requirements: {exc}") from exc
    interpreter = __import__("re").search(r"Requesting program interpreter: ([^]]+)\]", program)
    if not interpreter or not Path(interpreter.group(1)).is_file():
        raise ValueError("native GCFFlasher ELF loader is unavailable on this host")
    needed = set(__import__("re").findall(r"Shared library: \[([^]]+)\]", dynamic))
    ldconfig = shutil.which("ldconfig")
    if not ldconfig:
        raise ValueError("ldconfig is required to check native GCFFlasher shared libraries")
    try:
        library_cache = subprocess.run([ldconfig, "-p"], check=True, capture_output=True,
                                       text=True, timeout=5).stdout
    except (OSError, subprocess.SubprocessError) as exc:
        raise ValueError(f"cannot inspect host shared libraries: {exc}") from exc
    available = set(__import__("re").findall(r"\s+(lib[^\s]+)\s+\(libc6", library_cache))
    if needed - available:
        raise ValueError(f"native GCFFlasher shared libraries are unavailable: {sorted(needed - available)}")
    required = [tuple(map(int, value.split("."))) for value in __import__("re").findall(r"GLIBC_(\d+\.\d+)", versions)]
    host_glibc = tuple(map(int, platform.libc_ver()[1].split(".")[:2])) if platform.libc_ver()[0] == "glibc" else (0, 0)
    if not required or host_glibc < max(required):
        needed = ".".join(map(str, max(required))) if required else "unknown"
        raise ValueError(f"native GCFFlasher requires glibc {needed} or newer on this host")
    return binary


def _new_build_directory() -> Path:
    builds = CACHE / "builds"
    check_cache_path(builds, directory=True)
    builds.mkdir(parents=True, exist_ok=True)
    for index in range(1, 1000):
        destination = builds / f"bootprobe-{index:03d}"
        try:
            destination.mkdir(mode=0o700)
            return destination
        except FileExistsError:
            continue
    raise ValueError("too many prior build output directories")


def firmware_build(task_run_id: str | None = None) -> Path:
    task_run_id = task_run_id or uuid.uuid4().hex
    # Explicit task may fetch dependencies; container execution below has no network.
    setup()
    builder_image_id = _build_builder_image()
    source = CACHE / "sources/radio"
    patch = ROOT / "patches/bootprobe-source.diff"
    toolchain = CACHE / "toolchains/gcc-arm-none-eabi-10.3-2021.10"
    if not toolchain.is_dir():
        raise ValueError("pinned ARM toolchain extraction is missing")
    destination = _new_build_directory()
    uid = os.getuid()
    command = [
        "podman", "run", "--rm", "--platform=linux/amd64", "--network=none", "--read-only",
        "--userns=keep-id", "--user", f"{uid}:{os.getgid()}", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=256", "--memory=2g", "--cpus=4",
        "--tmpfs", "/work:rw,noexec,nosuid,size=2g,mode=1777",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=512m,mode=1777",
        "--mount", f"type=bind,src={source},target=/src,ro=true",
        "--mount", f"type=bind,src={patch},target=/patch/bootprobe-source.diff,ro=true",
        "--mount", f"type=bind,src={toolchain},target=/toolchain,ro=true",
        "--mount", f"type=bind,src={destination},target=/out,rw=true",
        builder_image_id, "bash", "/usr/local/bin/build-bootprobe.sh",
    ]
    subprocess.run(command, check=True, env=_podman_env())
    raw = destination / "ot-boot-probe.raw.bin"
    verify_cached_file(raw, sha256_file(raw), raw.stat().st_size)
    gcf = destination / "ot-boot-probe.type1.GCF"
    subprocess.run([sys.executable, str(ROOT / "tools/type1_encoder.py"), "--input", str(raw), "--output", str(gcf)], check=True)
    key = extract_public_type1_key(CACHE / "downloads/resultBTL.bin", CACHE / "public-type1.key")
    import type1_encoder
    if type1_encoder.KEY != key:
        raise ValueError("encoder key changed after build; GCF packaging refused")
    manifest = {
        "format": 1,
        "task_run_id": task_run_id,
        "target": "USB-only ConBee II BootProbe (experimental; execution unverified)",
        "source": {"url": SOURCES["radio"][0], "commit": SOURCES["radio"][1], "submodules": SUBMODULES,
                   "patch_sha256": sha256_file(patch)},
        "toolchain": {"url": TOOLCHAIN_URL, "sha256": TOOLCHAIN_SHA256,
                      "version": TOOLCHAIN_VERSION},
        "container": {"image": BUILDER_IMAGE, "image_id": builder_image_id, "base": BUILDER_BASE,
                      "apt_snapshot": "20261010T000000Z",
                      "packages": BUILDER_PACKAGES,
                      "containerfile_sha256": sha256_file(ROOT / "container/Containerfile"),
                      "build_script_sha256": sha256_file(ROOT / "container/build-bootprobe.sh")},
        "encoder_sha256": sha256_file(ROOT / "tools/type1_encoder.py"),
        "source_date_epoch": SOURCE_DATE_EPOCH,
        "public_key": {"url": BOOTLOADER_URL, "rom_sha256": BOOTLOADER_SHA256,
                       "offset": f"0x{KEY_OFFSET:x}", "key_sha256": hashlib.sha256(key).hexdigest()},
        "raw_image": {"file": raw.name, "size": raw.stat().st_size, "sha256": sha256_file(raw)},
        "gcf": {"file": gcf.name, "size": gcf.stat().st_size, "sha256": sha256_file(gcf)},
    }
    manifest_path = destination / "manifest.json"
    fd = os.open(manifest_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(manifest, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    validate_bootprobe_provenance(gcf, manifest_path)
    print(f"Build complete: {destination}")
    print(f"Raw SHA256: {manifest['raw_image']['sha256']}")
    print(f"GCF SHA256: {manifest['gcf']['sha256']}")
    return destination


def test_fixtures() -> None:
    prepare_cache()
    destination = CACHE / "fixtures/official-thread-0x01010700.GCF"
    check_cache_path(destination)
    package = acquire(OFFICIAL_RECOVERY_URL, destination,
                      OFFICIAL_RECOVERY_SHA256, OFFICIAL_RECOVERY_SIZE)
    import type1_encoder
    contents = package.read_bytes()
    decoded = type1_encoder.decode_type1(contents)
    if type1_encoder.pack_type1(decoded) != contents:
        raise ValueError("official GCF does not reconstruct byte-for-byte with the fixed encoder")
    if contents[13] != 0x73:
        raise ValueError("official recovery image header CRC is not the pinned 0x73 value")
    print(f"PASS official GCF SHA256={OFFICIAL_RECOVERY_SHA256}; byte-for-byte type1 round trip")


def test_native(task_run_id: str | None = None) -> None:
    task_run_id = task_run_id or uuid.uuid4().hex
    patch = (ROOT / "patches/bootprobe-source.diff").read_text(encoding="utf-8")
    marker = "diff --git c/src/BootProbe/main.c w/src/BootProbe/main.c\n"
    try:
        source_diff = patch.split(marker, 1)[1].split("\ndiff --git ", 1)[0]
    except IndexError as exc:
        raise ValueError("BootProbe patch has no main.c source hunk") from exc
    source = "\n".join(line[1:] for line in source_diff.splitlines()
                        if line.startswith("+") and not line.startswith("+++")) + "\n"
    source = source.replace("snapshot.boot_flag = *(volatile uint8_t *)0x4fff;",
                            "snapshot.boot_flag = host_boot_flag_read();")
    if source != (ROOT / "tests/native/bootprobe/probe_test.c").read_text(encoding="utf-8"):
        raise ValueError("native BootProbe harness differs from patched application outside host boot-flag substitution")
    builder_image_id = _build_builder_image()
    tests = ROOT / "tests/native/bootprobe"
    uid = os.getuid()
    command = [
        "podman", "run", "--rm", "--platform=linux/amd64", "--network=none", "--read-only",
        "--userns=keep-id", "--user", f"{uid}:{os.getgid()}", "--cap-drop=ALL", "--security-opt=no-new-privileges",
        "--pids-limit=64", "--memory=512m", "--tmpfs", "/tmp:rw,nosuid,size=128m,mode=1777",
        "--mount", f"type=bind,src={tests},target=/tests,ro=true", builder_image_id,
        "bash", "/usr/local/bin/test-bootprobe.sh",
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True, env=_podman_env())
    evidence_root = CACHE / "release-evidence/fix2"
    check_cache_path(evidence_root, directory=True)
    evidence_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    artifact = evidence_root / f"native-test-{task_run_id}.json"
    record = {"format": 1, "task_run_id": task_run_id, "container_image_id": builder_image_id,
              "test_script_sha256": sha256_file(ROOT / "container/test-bootprobe.sh"),
              "native_test_sources_sha256": {path.name: sha256_file(path) for path in sorted(tests.iterdir())
                                             if path.is_file()}}
    record.update({"returncode": completed.returncode, "stdout": completed.stdout, "stderr": completed.stderr})
    fd = os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    if completed.stdout:
        print(completed.stdout, end="")
    if completed.stderr:
        print(completed.stderr, end="", file=sys.stderr)
    if completed.returncode:
        raise subprocess.CalledProcessError(completed.returncode, command, completed.stdout, completed.stderr)


def test_uploader(task_run_id: str | None = None) -> None:
    """Compile and run the gate harness against the pinned, patched POSIX source."""
    task_run_id = task_run_id or uuid.uuid4().hex
    source = CACHE / "sources/gcfflasher"
    revision = SOURCES["gcfflasher"][1]
    verify_git_tree(source, revision)
    fixture = CACHE / "fixtures/official-thread-0x01010700.GCF"
    verify_cached_file(fixture, OFFICIAL_RECOVERY_SHA256, OFFICIAL_RECOVERY_SIZE)
    patch = ROOT / "patches/g1-single-attempt-flasher.patch"
    tests = ROOT / "tests/native/uploader"
    evidence_root = CACHE / "release-evidence/fix2"
    check_cache_path(evidence_root, directory=True)
    evidence_root.mkdir(parents=True, exist_ok=True, mode=0o700)
    output = evidence_root / f"uploader-native-{task_run_id}"
    check_cache_path(output, directory=True)
    output.mkdir(mode=0o700)
    builder_image_id = _build_builder_image()
    uid = os.getuid()
    command = [
        "podman", "run", "--rm", "--platform=linux/amd64", "--network=none", "--read-only",
        "--userns=keep-id", "--user", f"{uid}:{os.getgid()}", "--cap-drop=ALL",
        "--security-opt=no-new-privileges", "--pids-limit=64", "--memory=512m",
        "--tmpfs", "/work:rw,noexec,nosuid,size=512m,mode=1777",
        "--tmpfs", "/tmp:rw,noexec,nosuid,size=128m,mode=1777",
        "--tmpfs", "/sys:ro,nosuid,nodev,noexec,size=64k",
        "--mount", f"type=bind,src={source},target=/src,ro=true",
        "--mount", f"type=bind,src={patch},target=/patch/gcfflasher-single-attempt.patch,ro=true",
        "--mount", f"type=bind,src={tests},target=/tests,ro=true",
        "--mount", f"type=bind,src={fixture},target=/fixture.GCF,ro=true",
        "--mount", f"type=bind,src={output},target=/out,rw=true",
        builder_image_id, "bash", "/usr/local/bin/test-uploader.sh",
    ]
    completed = subprocess.run(command, check=False, capture_output=True, text=True, env=_podman_env())
    source_hashes = {
        path.relative_to(source).as_posix(): sha256_file(path)
        for path in sorted(source.rglob("*"))
        if path.is_file() and ".git" not in path.relative_to(source).parts
    }
    record = {
        "format": 1,
        "task_run_id": task_run_id,
        "container_image_id": builder_image_id,
        "source": {"url": SOURCES["gcfflasher"][0], "commit": revision,
                   "files_sha256": source_hashes},
        "patch_sha256": sha256_file(patch),
        "workflow_sha256": sha256_file(ROOT / "tools/release_workflow.py"),
        "test_script_sha256": sha256_file(ROOT / "container/test-uploader.sh"),
        "containerfile_sha256": sha256_file(ROOT / "container/Containerfile"),
        "native_test_sources_sha256": {path.name: sha256_file(path)
                                        for path in sorted(tests.iterdir()) if path.is_file()},
        "fixture_sha256": sha256_file(fixture),
        "harness_binary_sha256": sha256_file(output / "uploader-gate")
                                 if (output / "uploader-gate").is_file() else None,
        "compiled_uploader_sha256": sha256_file(output / "GCFFlasher-test")
                                    if (output / "GCFFlasher-test").is_file() else None,
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    artifact = evidence_root / f"uploader-native-{task_run_id}.json"
    fd = os.open(artifact, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as stream:
        json.dump(record, stream, indent=2, sort_keys=True)
        stream.write("\n")
        stream.flush()
        os.fsync(stream.fileno())
    if completed.stdout:
        print(completed.stdout, end="")
    if completed.stderr:
        print(completed.stderr, end="", file=sys.stderr)
    print(f"Native uploader gate evidence: {artifact}")
    if completed.returncode:
        raise subprocess.CalledProcessError(completed.returncode, command, completed.stdout, completed.stderr)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("setup", help="download and verify pinned public inputs")
    commands.add_parser("firmware-build", help="build the USB-only BootProbe in rootless Podman")
    commands.add_parser("test-fixtures", help="download and validate the pinned official GCF")
    commands.add_parser("test-native", help="run reviewed C harnesses inside network-disabled Podman")
    commands.add_parser("test-uploader", help="run the patched POSIX uploader gate harness in network-disabled Podman")
    commands.add_parser("build-uploader", help="build the local native GCFFlasher in rootless Podman")
    for command in ("flash-build", "flash-official"):
        child = commands.add_parser(command, help="perform one bounded flash attempt for an explicit confirmed image")
        child.add_argument("--device", required=True)
        child.add_argument("--image", type=Path, required=True)
        child.add_argument("--confirm-sha256", required=True)
        child.add_argument("--recovery-image", type=Path, required=True)
        child.add_argument("--dry-run", action="store_true")
        if command == "flash-build":
            child.add_argument("--manifest", type=Path, required=True)
    args = parser.parse_args(argv)
    task_run_id = uuid.uuid4().hex
    try:
        print(json.dumps({"task": args.command, "task_run_id": task_run_id}, sort_keys=True), flush=True)
        if args.command == "setup":
            setup()
            return 0
        if args.command == "firmware-build":
            firmware_build(task_run_id)
            return 0
        if args.command == "test-fixtures":
            test_fixtures()
            return 0
        if args.command == "test-native":
            test_native(task_run_id)
            return 0
        if args.command == "test-uploader":
            test_uploader(task_run_id)
            return 0
        if args.command == "build-uploader":
            build_native_uploader(task_run_id)
            return 0
        if args.command == "flash-official" and args.confirm_sha256 != OFFICIAL_RECOVERY_SHA256:
            raise ValueError("flash-official requires the exact pinned official recovery image SHA256")
        if args.command == "flash-official":
            verify_cached_file(args.image, OFFICIAL_RECOVERY_SHA256, OFFICIAL_RECOVERY_SIZE)
        else:
            actual_image_sha = validate_bootprobe_provenance(args.image, args.manifest)
            if args.confirm_sha256 != actual_image_sha:
                raise ValueError(f"image confirmation does not match exact SHA256 {actual_image_sha}")
        verify_cached_file(args.recovery_image, OFFICIAL_RECOVERY_SHA256, OFFICIAL_RECOVERY_SIZE)
        uploader = verify_native_uploader()
        properties = _identity(args.device)
        result = validate_flash_request(args.image, args.recovery_image, args.device,
                                        args.confirm_sha256, properties,
                                        manifest=getattr(args, "manifest", None),
                                        require_provenance=args.command == "flash-build",
                                        operation=args.command)
        uploader_device = verify_bootloader_target(args.device, result["serial"], properties)
        print(json.dumps({"status": "PREFLIGHT_VALID", **result}, sort_keys=True))
        print(f"Serial-bound bootloader path: {uploader_device}")
        if args.dry_run:
            print(f"Dry run only; uploader not started: {uploader}")
            return 0
        # Re-read the selected identity before any application-to-bootloader wait.
        current = _identity(args.device)
        if (current.get("SYSFS_SERIAL", current.get("ID_SERIAL_SHORT")) != result["serial"]
                or current.get("SYSFS_VENDOR_ID", current.get("ID_VENDOR_ID", "")).lower() != "1cf1"
                or current.get("SYSFS_MODEL_ID", current.get("ID_MODEL_ID", "")).lower() != "0030"):
            raise ValueError("selected ConBee identity changed immediately before uploader start")
        validate_flash_request(args.image, args.recovery_image, args.device,
                               args.confirm_sha256, current,
                               manifest=getattr(args, "manifest", None),
                               require_provenance=args.command == "flash-build",
                               operation=args.command)
        source_model = current.get("SYSFS_PRODUCT") or normalized_udev_model(current)
        if source_model != "ConBee II":
            print("Disconnect and reconnect the selected adapter now; waiting up to 120 seconds for its same-port bootloader.",
                  flush=True)
        uploader_device = wait_for_bootloader_target(args.device, result["serial"], current)
        verify_active_bootloader(uploader_device, result["serial"], current.get("SYSFS_USB_PATH"))
        expected_crc = Path(args.image).read_bytes()[13]
        expected_image_crc = 0x06 if args.command == "flash-build" else 0x73
        if expected_crc != expected_image_crc:
            raise ValueError("selected image has an unsupported GCF CRC byte")
        def authorize_opened_tty(opened_major: int, opened_minor: int, uploader_pid: int) -> None:
            opened = Path(uploader_device).stat()
            if not __import__("stat").S_ISCHR(opened.st_mode):
                raise ValueError("opened uploader target is not a character tty")
            if (os.major(opened.st_rdev), os.minor(opened.st_rdev)) != (opened_major, opened_minor):
                raise ValueError("opened tty identity differs from the selected serial-bound path")
            _assert_no_other_tty_users(opened_major, opened_minor, uploader_pid)
            verify_active_bootloader(uploader_device, result["serial"], current.get("SYSFS_USB_PATH"))

        operation = run_single_attempt(uploader, uploader_device, args.image, expected_crc,
                                       before_transfer=authorize_opened_tty,
                                       expected_image_sha256=args.confirm_sha256,
                                       task_run_id=task_run_id)
        print(json.dumps(operation, sort_keys=True))
        if operation.get("status") != "UPLOADER_REPORTED_SUCCESS":
            raise ValueError(f"single uploader attempt ended unverified: {operation.get('failure')}")
        print(json.dumps({"status": "APPLICATION_BOOT_VERIFICATION_PENDING",
                          "detail": "Uploader reported protocol success; operator must cold-power and verify application identity."},
                         sort_keys=True))
        return 0
    except (OSError, subprocess.SubprocessError, ValueError) as exc:
        print(f"release_workflow: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.path.insert(0, str(Path(__file__).resolve().parent))
    raise SystemExit(main())
