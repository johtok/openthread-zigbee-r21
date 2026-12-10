#!/usr/bin/env python3
"""Bounded Linux CDC capture and read-only Zigbee version query; never flash."""
import argparse
import ctypes
import errno
import fcntl
import json
import os
from pathlib import Path
import select
import struct
import stat
import termios
import time
import uuid


_close_output_fd = os.close


def _publish_output(parent, staging, destination):
    """Linux atomic no-clobber publication; unsupported kernels fail closed."""
    libc = ctypes.CDLL(None, use_errno=True)
    try:
        rename = libc.renameat2
    except AttributeError:
        raise OSError(errno.ENOSYS, 'atomic output publication unavailable') from None
    rename.argtypes = (ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                       ctypes.c_char_p, ctypes.c_uint)
    rename.restype = ctypes.c_int
    if rename(parent, os.fsencode(staging), parent, os.fsencode(destination), 1):
        code = ctypes.get_errno()
        raise OSError(code, os.strerror(code), destination)


def reserve_output(path):
    """Reserve private evidence streams, then atomically publish without clobbering.

    Private staging is not a security boundary against a malicious same-UID peer.
    """
    path = Path(path)
    parent = directory = None
    staging = None
    published = False
    streams = []
    try:
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.stat(path.name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            pass
        else:
            raise FileExistsError(errno.EEXIST, 'output already exists', str(path))
        staging = '.conbee-capture-' + uuid.uuid4().hex
        os.mkdir(staging, 0o700, dir_fd=parent)
        identity = os.stat(staging, dir_fd=parent, follow_symlinks=False)
        directory = os.open(staging, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW,
                            dir_fd=parent)
        opened = os.fstat(directory)
        if ((opened.st_dev, opened.st_ino) != (identity.st_dev, identity.st_ino)
                or not stat.S_ISDIR(opened.st_mode)
                or stat.S_IMODE(opened.st_mode) != 0o700
                or opened.st_uid != os.geteuid()):
            raise RuntimeError('output directory changed during reservation')
        for name in ('serial.bin', 'capture.json'):
            handle = os.open(name, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                             0o600, dir_fd=directory)
            try:
                stream = os.fdopen(handle, 'wb')
            except BaseException:
                _close_output_fd(handle)
                raise
            streams.append(stream)
        _publish_output(parent, staging, path.name)
        published = True
        owned_directory, directory = directory, None
        _close_output_fd(owned_directory)
        owned_parent, parent = parent, None
        _close_output_fd(owned_parent)
        return streams
    except BaseException as error:
        if staging is not None:
            retained = path if published else path.parent / staging
            error.add_note(f'partial output may remain at {retained}; parent was descriptor-anchored')
        for stream in streams:
            try:
                stream.close()
            except OSError as cleanup_error:
                error.add_note(f'output setup cleanup failed: {cleanup_error}')
        for handle in (directory, parent):
            if handle is not None:
                try:
                    _close_output_fd(handle)
                except OSError as cleanup_error:
                    error.add_note(f'output directory cleanup failed: {cleanup_error}')
        raise


def locate(serial, product=None):
    for link in Path('/dev/serial/by-id').glob('*' + serial + '*'):
        device = link.resolve()
        tty = Path('/sys/class/tty') / device.name / 'device'
        for usb in tty.resolve().parents:
            try:
                attrs = {n: (usb / n).read_text().strip()
                         for n in ('idVendor', 'idProduct', 'serial', 'product')}
            except OSError:
                continue
            if (attrs['idVendor'], attrs['idProduct'], attrs['serial']) != ('1cf1', '0030', serial):
                continue
            if product is None or attrs['product'] == product:
                return device, attrs
    return None


def open_raw(device):
    fd = os.open(device, os.O_RDWR | os.O_NOCTTY | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, termios.TIOCEXCL)
        attrs = termios.tcgetattr(fd)
        # Preserve GCFFlasher's BOTHER setup if already raw 115200.
        if attrs[0] or attrs[1] or attrs[3] or attrs[4] not in (termios.B115200, 115200):
            attrs[0] = attrs[1] = attrs[3] = 0
            attrs[2] = termios.CS8 | termios.CREAD | termios.CLOCAL | termios.B115200
            attrs[4] = attrs[5] = termios.B115200
            attrs[6][termios.VMIN] = attrs[6][termios.VTIME] = 0
            termios.tcsetattr(fd, termios.TCSANOW, attrs)
        fcntl.ioctl(fd, termios.TIOCMBIS, struct.pack('I', termios.TIOCM_DTR | termios.TIOCM_RTS))
        return fd
    except BaseException:
        os.close(fd)
        raise


def slip_frames(data):
    frame = bytearray()
    escaped = False
    invalid = False
    for byte in data:
        if byte == 0xc0:
            if frame and not escaped and not invalid:
                yield bytes(frame)
            frame.clear()
            escaped = invalid = False
        elif byte == 0xdb:
            if escaped:
                invalid = True
            escaped = True
        else:
            if escaped:
                if byte not in (0xdc, 0xdd):
                    invalid = True
                byte = {0xdc: 0xc0, 0xdd: 0xdb}.get(byte, byte)
            frame.append(byte)
            escaped = False


def version_from_wire(data):
    for frame in slip_frames(data):
        if len(frame) != 11:
            continue
        body, checksum = frame[:-2], int.from_bytes(frame[-2:], 'little')
        if (sum(body) + checksum) & 0xffff:
            continue
        if body[:3] != bytes((0x0d, 5, 0)) or int.from_bytes(body[3:5], 'little') != 9:
            continue
        return {'firmware': '0x%08x' % int.from_bytes(body[5:9], 'little'),
                'validated_frame': frame.hex()}
    return None


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('mode', choices=('capture', 'zigbee-version'))
    parser.add_argument('--serial', required=True)
    parser.add_argument('--seconds', type=float, default=30)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if not 0 < args.seconds <= 60:
        parser.error('seconds must be in (0, 60]')
    raw_output, report_output = reserve_output(args.output)
    start = time.monotonic()
    deadline = start + args.seconds
    data = bytearray()
    complete_boot_lines = []
    partial_disconnects = []
    pending = bytearray()
    pending_offset = 0
    events = []
    fd = None
    result = None
    query_sent = False
    capture_loop_ended = False
    acquisition_error = None
    cleanup_errors = []
    persistence_errors = []

    def close_serial():
        nonlocal fd
        owned, fd = fd, None
        if owned is not None:
            try:
                os.close(owned)
            except OSError as error:
                cleanup_errors.append(error)
                return error

    def persist(stream, content):
        try:
            if stream.write(content) != len(content):
                raise OSError('evidence write incomplete')
        except OSError as error:
            persistence_errors.append(error)
        finally:
            try:
                stream.close()
            except OSError as error:
                persistence_errors.append(error)

    product = 'ConBee II boot probe' if args.mode == 'capture' else None
    try:
        while time.monotonic() < deadline:
            if fd is None:
                found = locate(args.serial, product)
                if found is None:
                    time.sleep(0.1)
                    continue
                try:
                    fd = open_raw(found[0])
                except OSError as error:
                    events.append({'seconds': time.monotonic() - start, 'open_error': str(error)})
                    time.sleep(0.1)
                    continue
                events.append({'seconds': time.monotonic() - start, 'device': str(found[0]), **found[1]})
                if args.mode == 'zigbee-version' and not query_sent:
                    request = bytes.fromhex('c00d0500090000000000e5ffc0')
                    if not select.select([], [fd], [], 1)[1] or os.write(fd, request) != len(request):
                        raise RuntimeError('version request not written completely')
                    query_sent = True
            if not select.select([fd], [], [], 0.1)[0]:
                continue
            try:
                chunk = os.read(fd, 4096)
            except OSError as error:
                if error.errno == errno.EAGAIN:
                    continue
                events.append({'seconds': time.monotonic() - start, 'read_error': str(error)})
                if args.mode == 'capture' and pending:
                    partial_disconnects.append({'raw_byte_offset': pending_offset,
                                                'partial_hex': pending.hex(), 'reason': 'read_error'})
                    pending.clear()
                close_error = close_serial()
                if close_error is not None:
                    raise close_error
                query_sent = False
                if args.mode == 'zigbee-version':
                    data.clear()
                continue
            if chunk:
                if len(data) + len(chunk) > 1048576:
                    raise RuntimeError('capture exceeds 1 MiB limit')
                chunk_offset = len(data)
                data.extend(chunk)
                if args.mode == 'capture':
                    if not pending:
                        pending_offset = chunk_offset
                    pending.extend(chunk)
                    while b'\n' in pending:
                        raw_line, _, remainder = pending.partition(b'\n')
                        line = raw_line[:-1] if raw_line.endswith(b'\r') else raw_line
                        if line.startswith(b'BOOT '):
                            try:
                                complete_boot_lines.append(line.decode('ascii'))
                            except UnicodeDecodeError:
                                pass
                        consumed = len(raw_line) + 1
                        pending = bytearray(remainder)
                        pending_offset += consumed
            else:
                events.append({'seconds': time.monotonic() - start, 'eof': True})
                if args.mode == 'capture' and pending:
                    partial_disconnects.append({'raw_byte_offset': pending_offset,
                                                'partial_hex': pending.hex(), 'reason': 'eof'})
                    pending.clear()
                close_error = close_serial()
                if close_error is not None:
                    raise close_error
                query_sent = False
                if args.mode != 'capture':
                    data.clear()
                continue
            if args.mode == 'zigbee-version':
                result = version_from_wire(data)
                if result is not None:
                    break
        capture_loop_ended = True
    except BaseException as error:
        if not any(error is cleanup for cleanup in cleanup_errors):
            acquisition_error = error
    finally:
        close_serial()
        if args.mode == 'capture' and pending:
            partial_disconnects.append({'raw_byte_offset': pending_offset,
                                        'partial_hex': pending.hex(),
                                        'reason': 'deadline' if capture_loop_ended else 'exception'})
            pending.clear()
        persist(raw_output, data)
        reported_boot_lines = complete_boot_lines
        if args.mode != 'capture':
            lines = data.decode('ascii', errors='replace').splitlines()
            reported_boot_lines = [line for line in lines[:-1] if line.startswith('BOOT ')]
            if data.endswith(b'\n') and lines and lines[-1].startswith('BOOT '):
                reported_boot_lines.append(lines[-1])
        report = {'serial': args.serial, 'mode': args.mode,
                  'duration_seconds': time.monotonic() - start, 'events': events,
                  'uart_payload_writes': 0 if args.mode == 'capture' else 'CMD0D only',
                  'version_result': result,
                  'complete_boot_lines': reported_boot_lines,
                  'disconnect_partials': partial_disconnects if args.mode == 'capture' else [],
                  'capture_loop_ended': capture_loop_ended,
                  'acquisition_error': str(acquisition_error) if acquisition_error is not None else None,
                  'cleanup_errors': [str(error) for error in cleanup_errors],
                  'persistence_errors': [str(error) for error in persistence_errors],
                  'successful': acquisition_error is None and not cleanup_errors and not persistence_errors}
        persist(report_output, (json.dumps(report, indent=2) + '\n').encode('utf-8'))
    if acquisition_error is not None:
        raise acquisition_error
    if cleanup_errors or persistence_errors:
        raise (cleanup_errors + persistence_errors)[0]
    print(json.dumps(report, indent=2))
    if args.mode == 'zigbee-version' and result is None:
        raise SystemExit('No validated version response')


if __name__ == '__main__':
    main()
