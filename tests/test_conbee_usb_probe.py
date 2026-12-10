import contextlib
import importlib.util
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock


SOURCE = Path(__file__).parents[1] / 'tools' / 'conbee_usb_probe.py'
SPEC = importlib.util.spec_from_file_location('capture_probe', SOURCE)
probe = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(probe)

FULL = (b'BOOT seq=00000000 did=1234ABCD rcause=7F wdt_ctrl=01 '
        b'wdt_config=02 wdt_ewctrl=03 osc8m=11223344 dfllctrl=AABBCCDD '
        b'gclk_genctrl=55667788 gclk_clkctrl=1234 ahbmask=00000111 '
        b'apbbmask=00000222 boot_flag=5A\n')


class CaptureTests(unittest.TestCase):
    def test_early_destination_race_rejects_helper_and_main(self):
        for use_main in (False, True):
            for symlink in (False, True):
                with self.subTest(main=use_main, symlink=symlink), tempfile.TemporaryDirectory() as directory:
                    output = Path(directory) / 'capture'
                    saved = Path(directory) / 'owned'
                    foreign = Path(directory) / 'foreign'
                    foreign.mkdir(mode=0o700)
                    (foreign / 'sentinel').write_bytes(b'foreign')
                    real_mkdir = probe.os.mkdir
                    injected = False
                    def race(path, *args, **kwargs):
                        nonlocal injected
                        result = real_mkdir(path, *args, **kwargs)
                        if not injected:
                            injected = True
                            if output.exists():
                                output.rename(saved)
                            if symlink:
                                output.symlink_to(foreign, target_is_directory=True)
                            else:
                                foreign.rename(output)
                        return result
                    with mock.patch.object(probe.os, 'mkdir', side_effect=race), \
                         mock.patch.object(probe, 'locate', return_value=None) as locate, \
                         mock.patch.object(probe, 'open_raw') as opened, \
                         mock.patch.object(probe.time, 'sleep'), \
                         mock.patch.object(probe.time, 'monotonic', side_effect=[0, 0, 31, 31]), \
                         mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]), \
                         contextlib.redirect_stdout(io.StringIO()):
                        with self.assertRaises(FileExistsError):
                            if use_main:
                                probe.main()
                            else:
                                streams = probe.reserve_output(output)
                                for stream in streams:
                                    stream.close()
                    self.assertTrue(injected)
                    locate.assert_not_called()
                    opened.assert_not_called()
                    target = foreign if symlink else output
                    self.assertEqual(sorted(p.name for p in target.iterdir()), ['sentinel'])
                    self.assertEqual((target / 'sentinel').read_bytes(), b'foreign')

    def test_directory_close_failure_closes_reserved_streams(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            streams = []
            real_fdopen = probe.os.fdopen
            real_close = probe._close_output_fd
            def remember(*args, **kwargs):
                stream = real_fdopen(*args, **kwargs)
                streams.append(stream)
                return stream
            def fail_close(handle):
                real_close(handle)
                raise OSError('directory close failed')
            with mock.patch.object(probe.os, 'fdopen', side_effect=remember), \
                 mock.patch.object(probe, '_close_output_fd', side_effect=fail_close):
                with self.assertRaisesRegex(OSError, 'directory close failed'):
                    probe.reserve_output(output)
            self.assertEqual(len(streams), 2)
            self.assertTrue(all(stream.closed for stream in streams))

    def test_reservation_replacement_before_directory_open_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            foreign = Path(directory) / 'foreign'
            foreign.mkdir(mode=0o700)
            real_open = probe.os.open
            def replace(path, flags, *args, **kwargs):
                if str(path).startswith('.conbee-capture-') and flags & probe.os.O_DIRECTORY:
                    stage = Path(directory) / path
                    stage.rename(Path(directory) / 'owned')
                    foreign.rename(stage)
                return real_open(path, flags, *args, **kwargs)
            with mock.patch.object(probe.os, 'open', side_effect=replace), \
                 mock.patch.object(probe, 'locate') as locate, \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]):
                with self.assertRaisesRegex(RuntimeError, 'changed during reservation'):
                    probe.main()
            locate.assert_not_called()
            self.assertFalse(output.exists())
            stage = next(Path(directory).glob('.conbee-capture-*'))
            self.assertEqual(list(stage.iterdir()), [])

    def test_setup_failure_closes_owned_handles_and_preserves_foreign_file(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            real_open = probe.os.open
            reserved = []
            def insert(path, flags, *args, **kwargs):
                if path == 'capture.json':
                    (next(Path(directory).glob('.conbee-capture-*')) / 'capture.json').write_bytes(b'foreign')
                handle = real_open(path, flags, *args, **kwargs)
                reserved.append(handle)
                return handle
            with mock.patch.object(probe.os, 'open', side_effect=insert), \
                 mock.patch.object(probe, 'locate') as locate:
                with self.assertRaises(FileExistsError):
                    probe.reserve_output(output)
            locate.assert_not_called()
            for handle in reserved:
                with self.assertRaises(OSError):
                    probe.os.fstat(handle)
            stage = next(Path(directory).glob('.conbee-capture-*'))
            self.assertFalse(output.exists())
            self.assertEqual((stage / 'capture.json').read_bytes(), b'foreign')
            self.assertEqual((stage / 'serial.bin').read_bytes(), b'')

    def test_reserved_raw_close_failure_is_nonzero_and_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            reserve = probe.reserve_output
            def failing_reserve(path):
                raw, report = reserve(path)
                class FailClose:
                    def write(self, data):
                        return raw.write(data)
                    def close(self):
                        raw.close()
                        raise OSError('raw evidence close failed')
                return FailClose(), report
            with mock.patch.object(probe, 'reserve_output', side_effect=failing_reserve), \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 31, 31]), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]):
                with self.assertRaisesRegex(OSError, 'raw evidence close failed'):
                    probe.main()
            report = json.loads((output / 'capture.json').read_text())
            self.assertFalse(report['successful'])
            self.assertIn('raw evidence close failed', report['persistence_errors'][0])

    def test_close_failure_preserves_partial_and_acquisition_error(self):
        self.close_failure(select_error=True)

    def test_close_failure_alone_is_unsuccessful_with_evidence(self):
        self.close_failure(select_error=False)

    def close_failure(self, select_error):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            partial = b'BOOT seq=partial'
            ready = [([42], [], []), OSError('select failed')] if select_error else [([42], [], []), ([], [], [])]
            with mock.patch.object(probe, 'locate', return_value=(Path('/mock/tty'), {})), \
                 mock.patch.object(probe, 'open_raw', return_value=42), \
                 mock.patch.object(probe.select, 'select', side_effect=ready), \
                 mock.patch.object(probe.os, 'read', return_value=partial), \
                 mock.patch.object(probe.os, 'close', side_effect=OSError('serial close failed')) as close, \
                 mock.patch.object(probe.os, 'write', side_effect=AssertionError('capture UART write')), \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 0, 0, 0, 31, 31]), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaises(OSError):
                    probe.main()
            close.assert_called_once_with(42)
            self.assertEqual((output / 'serial.bin').read_bytes(), partial)
            report = json.loads((output / 'capture.json').read_text())
            self.assertFalse(report['successful'])
            self.assertEqual(report['capture_loop_ended'], not select_error)
            self.assertIn('serial close failed', report['cleanup_errors'][0])
            if select_error:
                self.assertIn('select failed', report['acquisition_error'])
            else:
                self.assertIsNone(report['acquisition_error'])
            self.assertEqual(report['complete_boot_lines'], [])
            self.assertEqual(report['disconnect_partials'][0]['reason'], 'exception' if select_error else 'deadline')

    def test_replacement_during_acquisition_writes_only_reserved_files(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            saved = Path(directory) / 'owned'
            foreign = Path(directory) / 'foreign'
            foreign.mkdir()
            for name in ('serial.bin', 'capture.json'):
                (foreign / name).write_bytes(b'foreign')
            def locate(*_args):
                output.rename(saved)
                output.symlink_to(foreign, target_is_directory=True)
                return None
            with mock.patch.object(probe, 'locate', side_effect=locate), \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 0, 31, 31]), \
                 mock.patch.object(probe.time, 'sleep'), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]), \
                 contextlib.redirect_stdout(io.StringIO()):
                probe.main()
            for name in ('serial.bin', 'capture.json'):
                self.assertEqual((foreign / name).read_bytes(), b'foreign')
            self.assertEqual((saved / 'serial.bin').read_bytes(), b'')
            self.assertEqual(json.loads((saved / 'capture.json').read_text())['events'], [])

    def test_destination_insertion_before_mkdir_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            real_mkdir = probe.os.mkdir
            def insert(path, *args, **kwargs):
                real_mkdir(output, 0o700)
                (output / 'serial.bin').write_bytes(b'foreign')
                return real_mkdir(path, *args, **kwargs)
            with mock.patch.object(probe.os, 'mkdir', side_effect=insert), \
                 mock.patch.object(probe, 'locate') as locate, \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]):
                with self.assertRaises(FileExistsError):
                    probe.main()
            locate.assert_not_called()
            self.assertEqual((output / 'serial.bin').read_bytes(), b'foreign')

    def test_kernel_publication_refuses_empty_destination_without_clobber(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            publish = probe._publish_output
            foreign_identity = None
            streams = []
            fdopen = probe.os.fdopen
            def remember(*args, **kwargs):
                stream = fdopen(*args, **kwargs)
                streams.append(stream)
                return stream
            def insert(parent, staging, destination):
                nonlocal foreign_identity
                output.mkdir(mode=0o700)
                foreign_identity = output.stat().st_ino
                publish(parent, staging, destination)
            with mock.patch.object(probe, '_publish_output', side_effect=insert), \
                 mock.patch.object(probe.os, 'fdopen', side_effect=remember), \
                 mock.patch.object(probe, 'locate') as locate, \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]):
                with self.assertRaises(FileExistsError):
                    probe.main()
            locate.assert_not_called()
            self.assertEqual(output.stat().st_ino, foreign_identity)
            self.assertEqual(list(output.iterdir()), [])
            self.assertEqual(len(streams), 2)
            self.assertTrue(all(stream.closed for stream in streams))
            stage = next(Path(directory).glob('.conbee-capture-*'))
            self.assertEqual(sorted(p.name for p in stage.iterdir()), ['capture.json', 'serial.bin'])

    def test_kernel_publication_success_reserves_private_modes(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            streams = probe.reserve_output(output)
            for stream, content in zip(streams, (b'raw', b'report')):
                stream.write(content)
                stream.close()
            self.assertEqual(output.stat().st_mode & 0o777, 0o700)
            for name, content in (('serial.bin', b'raw'), ('capture.json', b'report')):
                self.assertEqual((output / name).stat().st_mode & 0o777, 0o600)
                self.assertEqual((output / name).read_bytes(), content)
            self.assertEqual(list(Path(directory).glob('.conbee-capture-*')), [])

    def test_unsupported_atomic_publication_fails_closed(self):
        for missing in (False, True):
            with self.subTest(missing=missing), tempfile.TemporaryDirectory() as directory:
                output = Path(directory) / 'capture'
                libc = mock.Mock()
                if missing:
                    del libc.renameat2
                else:
                    libc.renameat2.return_value = -1
                with mock.patch.object(probe.ctypes, 'CDLL', return_value=libc), \
                     mock.patch.object(probe.ctypes, 'get_errno', return_value=probe.errno.ENOSYS), \
                     mock.patch.object(probe.os, 'rename', side_effect=AssertionError('insecure fallback')), \
                     mock.patch.object(probe, 'locate') as locate, \
                     mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]):
                    with self.assertRaises(OSError) as raised:
                        probe.main()
                self.assertEqual(raised.exception.errno, probe.errno.ENOSYS)
                locate.assert_not_called()
                self.assertFalse(output.exists())
                stage = next(Path(directory).glob('.conbee-capture-*'))
                self.assertEqual(sorted(p.name for p in stage.iterdir()), ['capture.json', 'serial.bin'])
                self.assertIn(str(stage), ' '.join(raised.exception.__notes__))

    def test_existing_evidence_is_rejected_before_acquisition(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            output.mkdir()
            (output / 'serial.bin').write_bytes(b'prior')
            foreign = Path(directory) / 'foreign'
            foreign.write_bytes(b'foreign')
            (output / 'capture.json').symlink_to(foreign)
            with mock.patch.object(probe, 'locate') as locate, \
                 mock.patch.object(probe, 'open_raw') as opened, \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 31, 31]), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]):
                with self.assertRaises(FileExistsError):
                    probe.main()
            locate.assert_not_called()
            opened.assert_not_called()
            self.assertEqual((output / 'serial.bin').read_bytes(), b'prior')
            self.assertEqual(foreign.read_bytes(), b'foreign')

    def test_existing_directory_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'capture'
            output.symlink_to(directory, target_is_directory=True)
            with mock.patch.object(probe, 'locate') as locate, \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 31, 31]), \
                 contextlib.redirect_stdout(io.StringIO()), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'test', '--output', str(output)]):
                with self.assertRaises(FileExistsError):
                    probe.main()
            locate.assert_not_called()

    def capture(self, sessions, end='eof', deadline=False):
        """sessions are lists of actual read chunks, one list per opened fd."""
        with tempfile.TemporaryDirectory() as directory:
            directory = str(Path(directory) / 'capture')
            queues = [list(session) for session in sessions]
            current = {'index': -1}
            locate_args = []
            close_calls = []
            clock = iter([0, 0] + [0.01] * 40 + [31] * 8)

            def open_raw(_device):
                current['index'] += 1
                return current['index'] + 10

            def locate(*_args):
                locate_args.append(_args)
                if current['index'] + 1 >= len(queues):
                    return None
                return (Path('/mock/tty'), {})

            def read(fd, _size):
                queue = queues[fd - 10]
                if queue:
                    item = queue.pop(0)
                    if isinstance(item, BaseException):
                        raise item
                    return item
                if deadline:
                    raise AssertionError('unexpected read at deadline')
                return b''

            def select_ready(read_fds, _write, _except, _timeout):
                if read_fds:
                    return read_fds, [], []
                return [], [], []

            def close(fd):
                close_calls.append(fd)

            with mock.patch.object(probe, 'locate', side_effect=locate), \
                 mock.patch.object(probe, 'open_raw', side_effect=open_raw), \
                 mock.patch.object(probe.select, 'select', side_effect=select_ready), \
                 mock.patch.object(probe.os, 'read', side_effect=read), \
                 mock.patch.object(probe.os, 'close', side_effect=close), \
                 mock.patch.object(probe.os, 'write', side_effect=AssertionError('capture UART write')), \
                 mock.patch.object(probe.time, 'monotonic', side_effect=lambda: next(clock, 31)), \
                 mock.patch.object(probe.time, 'sleep'), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'TEST-SERIAL-0001',
                                         '--seconds', '30', '--output', directory]), \
                 contextlib.redirect_stdout(io.StringIO()):
                probe.main()
            self.locate_args = locate_args
            self.close_calls = close_calls
            return ((Path(directory) / 'serial.bin').read_bytes(),
                    json.loads((Path(directory) / 'capture.json').read_text()))

    def test_actual_full_lf_record_is_reported(self):
        raw, report = self.capture([[FULL]])
        self.assertEqual(raw, FULL)
        self.assertEqual(report['complete_boot_lines'], [FULL[:-1].decode('ascii')])

    def test_partial_eof_is_raw_but_not_complete(self):
        raw, report = self.capture([[FULL[:-2]]])
        self.assertEqual(raw, FULL[:-2])
        self.assertEqual(report['complete_boot_lines'], [])
        self.assertEqual(report['disconnect_partials'][0]['partial_hex'], FULL[:-2].hex())

    def test_split_record_completes_only_after_real_lf_same_session(self):
        raw, report = self.capture([[FULL[:17], FULL[17:]]])
        self.assertEqual(raw, FULL)
        self.assertEqual(report['complete_boot_lines'], [FULL[:-1].decode('ascii')])

    def test_read_error_partial_is_not_complete(self):
        raw, report = self.capture([[FULL[:-2], OSError(5, 'owned disconnect')]], end='read_error')
        self.assertEqual(raw, FULL[:-2])
        self.assertEqual(report['complete_boot_lines'], [])

    def test_partials_from_distinct_sessions_never_join(self):
        raw, report = self.capture([[b'BOO'], [b'T seq=...\n']])
        self.assertEqual(raw, b'BOOT seq=...\n')
        self.assertEqual(report['complete_boot_lines'], [])

    def test_full_records_across_sessions_both_survive(self):
        raw, report = self.capture([[FULL], [FULL]])
        self.assertEqual(raw, FULL + FULL)
        self.assertEqual(report['complete_boot_lines'], [FULL[:-1].decode()] * 2)

    def test_crlf_is_normalized_only_in_report(self):
        record = FULL[:-1] + b'\r\n'
        raw, report = self.capture([[record]])
        self.assertEqual(raw, record)
        self.assertEqual(report['complete_boot_lines'], [FULL[:-1].decode()])

    def test_eof_truncated_boot_flag_reproduction_is_not_complete(self):
        truncated = FULL[:-2]
        raw, report = self.capture([[truncated]])
        self.assertTrue(truncated.startswith(b'BOOT ') and truncated.endswith(b'boot_flag=5'))
        self.assertEqual(raw, truncated)
        self.assertEqual(report['complete_boot_lines'], [])

    def test_read_error_truncated_boot_flag_is_not_complete(self):
        truncated = FULL[:-2]
        raw, report = self.capture([[truncated, OSError(5, 'owned disconnect')]])
        self.assertEqual(raw, truncated)
        self.assertEqual(report['complete_boot_lines'], [])
        self.assertIn(10, self.close_calls)

    def test_size_cap_error_closes_fd_and_preserves_no_extra_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = str(Path(directory) / 'capture')
            with mock.patch.object(probe, 'locate', return_value=(Path('/mock/tty'), {})), \
                 mock.patch.object(probe, 'open_raw', return_value=42), \
                 mock.patch.object(probe.select, 'select', return_value=([42], [], [])), \
                 mock.patch.object(probe.os, 'read', return_value=b'x' * 1048577), \
                 mock.patch.object(probe.os, 'close') as close, \
                 mock.patch.object(probe.os, 'write', side_effect=AssertionError('capture UART write')), \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 0, 0.01, 0.01]), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'TEST-SERIAL-0001',
                                         '--seconds', '30', '--output', directory]), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, '1 MiB limit'):
                    probe.main()
            close.assert_called_once_with(42)
            self.assertEqual((Path(directory) / 'serial.bin').read_bytes(), b'')

    def test_select_error_partial_reports_exception_and_preserves_raw_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = str(Path(directory) / 'capture')
            partial = b'BOOT seq=partial'
            with mock.patch.object(probe, 'locate', return_value=(Path('/mock/tty'), {})), \
                 mock.patch.object(probe, 'open_raw', return_value=42), \
                 mock.patch.object(probe.select, 'select', side_effect=[([42], [], []), OSError(5, 'select failed')]), \
                 mock.patch.object(probe.os, 'read', return_value=partial), \
                 mock.patch.object(probe.os, 'close') as close, \
                 mock.patch.object(probe.os, 'write', side_effect=AssertionError('capture UART write')), \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 0] + [0.01] * 10), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'TEST-SERIAL-0001',
                                         '--seconds', '30', '--output', directory]), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(OSError, 'select failed'):
                    probe.main()
            close.assert_called_once_with(42)
            self.assertEqual((Path(directory) / 'serial.bin').read_bytes(), partial)
            report = json.loads((Path(directory) / 'capture.json').read_text())
            self.assertEqual(report['complete_boot_lines'], [])
            self.assertEqual(report['disconnect_partials'][0]['partial_hex'], partial.hex())
            self.assertNotEqual(report['disconnect_partials'][0]['reason'], 'deadline')

    def test_size_cap_exception_partial_reports_exception_and_preserves_raw_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            directory = str(Path(directory) / 'capture')
            partial = b'BOOT seq=partial'
            with mock.patch.object(probe, 'locate', return_value=(Path('/mock/tty'), {})), \
                 mock.patch.object(probe, 'open_raw', return_value=42), \
                 mock.patch.object(probe.select, 'select', return_value=([42], [], [])), \
                 mock.patch.object(probe.os, 'read', side_effect=[partial, b'x' * 1048577]), \
                 mock.patch.object(probe.os, 'close') as close, \
                 mock.patch.object(probe.os, 'write', side_effect=AssertionError('capture UART write')), \
                 mock.patch.object(probe.time, 'monotonic', side_effect=[0, 0] + [0.01] * 10), \
                 mock.patch('sys.argv', ['probe', 'capture', '--serial', 'TEST-SERIAL-0001',
                                         '--seconds', '30', '--output', directory]), \
                 contextlib.redirect_stdout(io.StringIO()):
                with self.assertRaisesRegex(RuntimeError, '1 MiB limit'):
                    probe.main()
            close.assert_called_once_with(42)
            self.assertEqual((Path(directory) / 'serial.bin').read_bytes(), partial)
            report = json.loads((Path(directory) / 'capture.json').read_text())
            self.assertEqual(report['complete_boot_lines'], [])
            self.assertEqual(report['disconnect_partials'][0]['partial_hex'], partial.hex())
            self.assertNotEqual(report['disconnect_partials'][0]['reason'], 'deadline')

    def test_locate_capture_keeps_boot_product_filter(self):
        self.capture([[FULL]])
        self.assertIn(('TEST-SERIAL-0001', 'ConBee II boot probe'), self.locate_args)

    def test_open_raw_keeps_explicit_dtr_rts_state(self):
        calls = []
        attrs = [0, 0, 0, 0, 4098, 4098, [0] * 32]
        with mock.patch.object(probe.os, 'open', return_value=42), \
             mock.patch.object(probe.fcntl, 'ioctl', side_effect=lambda *a: calls.append(a)), \
             mock.patch.object(probe.termios, 'tcgetattr', return_value=attrs), \
             mock.patch.object(probe.termios, 'tcsetattr'), \
             mock.patch.object(probe.termios, 'TIOCEXCL', 1), \
             mock.patch.object(probe.termios, 'TIOCMBIS', 2), \
             mock.patch.object(probe.termios, 'TIOCM_DTR', 4), \
             mock.patch.object(probe.termios, 'TIOCM_RTS', 8):
            self.assertEqual(probe.open_raw('/mock/tty'), 42)
        self.assertEqual(calls[0][1], 1)
        self.assertEqual(calls[1][1], 2)
        self.assertEqual(calls[1][2], (12).to_bytes(4, byteorder='little'))


if __name__ == '__main__':
    unittest.main()
