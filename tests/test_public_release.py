import hashlib
import importlib.util
import json
import sys
import tempfile
import unittest
from pathlib import Path
from unittest import mock

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "tools"))
SPEC = importlib.util.spec_from_file_location(
    "release_workflow", ROOT / "tools" / "release_workflow.py"
)
release = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(release)


class ReleaseWorkflowTests(unittest.TestCase):
    def test_public_flash_protocol_is_curated_outside_ignored_lab_supervisor(self):
        helper = ROOT / "tools/public_flash_protocol.py"
        self.assertTrue(helper.is_file())
        self.assertNotIn("recovery_supervisor", helper.read_text())

    def test_pinned_uploader_blocks_before_programming_and_claims_tty_exclusively(self):
        patch = (ROOT / "patches/g1-single-attempt-flasher.patch").read_text()
        self.assertIn("TIOCEXCL", patch)
        self.assertIn("UPLOAD_GATE_DEVICE", patch)
        self.assertIn("PL_RequireUploadAuthorization() != GCF_SUCCESS", patch)
        self.assertIn("authorization != 'Y'", patch)

    def test_runner_refuses_success_without_opened_tty_authorization_gate(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nprintf 'bootloader detected\\nfirmware successful written\\n'\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                6, wait_seconds=2, transfer_seconds=2)
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertEqual(result["failure"], "IDENTITY_GATE_MISSING")

    def test_microchip_cmsis_license_preserves_verbatim_upstream_notice_block(self):
        notice = (ROOT / "docs/licenses/Microchip-SAMR21-license.txt").read_text()
        expected = """ * Copyright (c) 2015-2018 Microchip Technology Inc. and its subsidiaries.
 *
 * \\asf_license_start
 *
 * \\page License
 *
 * Subject to your compliance with these terms, you may use Microchip
 * software and any derivatives exclusively with Microchip products.
 * It is your responsibility to comply with third party license terms applicable
 * to your use of third party software (including open source software) that
 * may accompany Microchip software.
 *
 * THIS SOFTWARE IS SUPPLIED BY MICROCHIP "AS IS". NO WARRANTIES,
 * WHETHER EXPRESS, IMPLIED OR STATUTORY, APPLY TO THIS SOFTWARE,
 * INCLUDING ANY IMPLIED WARRANTIES OF NON-INFRINGEMENT, MERCHANTABILITY,
 * AND FITNESS FOR A PARTICULAR PURPOSE. IN NO EVENT WILL MICROCHIP BE
 * LIABLE FOR ANY INDIRECT, SPECIAL, PUNITIVE, INCIDENTAL OR CONSEQUENTIAL
 * LOSS, DAMAGE, COST OR EXPENSE OF ANY KIND WHATSOEVER RELATED TO THE
 * SOFTWARE, HOWEVER CAUSED, EVEN IF MICROCHIP HAS BEEN ADVISED OF THE
 * POSSIBILITY OR THE DAMAGES ARE FORESEEABLE.  TO THE FULLEST EXTENT
 * ALLOWED BY LAW, MICROCHIP'S TOTAL LIABILITY ON ALL CLAIMS IN ANY WAY
 * RELATED TO THIS SOFTWARE WILL NOT EXCEED THE AMOUNT OF FEES, IF ANY,
 * THAT YOU HAVE PAID DIRECTLY TO MICROCHIP FOR THIS SOFTWARE.
 *
 * \\asf_license_stop"""
        self.assertIn(expected, notice)

    def test_single_attempt_runner_validates_rx_crc_and_starts_one_uploader(self):
        import os
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nprintf 'polling for bootloader\\nUPLOAD_GATE_DEVICE:0:0\\nbootloader detected\\nrecv: 2356414c49442043524320307830360a (16)\\nfirmware successful written\\n'\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            calls = []
            def spawn(*args, **kwargs):
                calls.append(args[0])
                return release.subprocess.Popen(*args, **kwargs)
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, popen_factory=spawn, wait_seconds=3,
                                                transfer_seconds=3, before_transfer=lambda *_: None)
            self.assertEqual(result["status"], "UPLOADER_REPORTED_SUCCESS")
            self.assertEqual(result["received_crc"], "0x06")
            self.assertTrue(result["polling_seen"])
            self.assertEqual(len(calls), 1)

    def test_single_attempt_runner_accepts_already_connected_bootloader_without_polling(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nprintf 'UPLOAD_GATE_DEVICE:0:0\\nbootloader detected\\nrecv: 2356414c49442043524320307830360a (16)\\nfirmware successful written\\n'\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, wait_seconds=3, transfer_seconds=3, before_transfer=lambda *_: None)
            self.assertEqual(result["status"], "UPLOADER_REPORTED_SUCCESS")
            self.assertFalse(result["polling_seen"])

    def test_single_attempt_runner_rejects_rx_error_even_with_success_banner(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nprintf 'polling for bootloader\\nUPLOAD_GATE_DEVICE:0:0\\nbootloader detected\\nrecv: 23455252204352430a (9)\\nrecv: 2356414c49442043524320307830360a (16)\\nfirmware successful written\\n'\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, wait_seconds=3, transfer_seconds=3, before_transfer=lambda *_: None)
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertEqual(result["failure"], "RX_SEMANTIC_ERROR")

    def test_transfer_budget_starts_when_fake_bootloader_is_detected(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nsleep 0.12\nprintf 'polling for bootloader\\nUPLOAD_GATE_DEVICE:0:0\\n'\nsleep 0.12\nprintf 'bootloader detected\\n'\nsleep 0.12\nprintf 'recv: 2356414c49442043524320307830360a (16)\\nfirmware successful written\\n'\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, wait_seconds=0.5, transfer_seconds=0.2, before_transfer=lambda *_: None)
            self.assertEqual(result["status"], "UPLOADER_REPORTED_SUCCESS")

    def test_bootloader_identity_is_rechecked_before_transfer(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            marker = Path(temp) / "programming-started"
            executable.write_text(
                "#!/usr/bin/python3\nimport os\n"
                "print('UPLOAD_GATE_DEVICE:0:0', flush=True)\n"
                "ack = os.read(0, 1)\n"
                f"if ack == b'Y': open({str(marker)!r}, 'wb').close()\n"
            )
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, wait_seconds=2, transfer_seconds=2,
                                                before_transfer=lambda *_: (_ for _ in ()).throw(ValueError("changed")))
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertEqual(result["failure"], "DEVICE_IDENTITY_CHANGED")
            self.assertTrue(result["cleanup_verified"])
            self.assertFalse(marker.exists())

    def test_cancellation_during_opened_tty_authorization_never_acknowledges(self):
        import os
        for sig in (__import__("signal").SIGINT, __import__("signal").SIGTERM):
            with self.subTest(signal=sig):
                with tempfile.TemporaryDirectory() as temp:
                    root = Path(temp)
                    marker = root / "programming-started"
                    executable = root / "fake-uploader"
                    executable.write_text(
                        "#!/usr/bin/python3\nimport os, sys\n"
                        "print('UPLOAD_GATE_DEVICE:1:2', flush=True)\n"
                        "ack = os.read(0, 1)\n"
                        f"if ack == b'Y': open({str(marker)!r}, 'wb').close()\n"
                    )
                    executable.chmod(0o755)
                    image = root / "image.GCF"
                    image.write_bytes(b"fixture")
                    evidence = root / "evidence"
                    def cancel_during_authorization(*_):
                        os.kill(os.getpid(), sig)
                    result = release.run_single_attempt(
                        executable, "/dev/serial/by-id/synthetic", image, 6,
                        wait_seconds=2, transfer_seconds=2,
                        before_transfer=cancel_during_authorization, evidence_root=evidence,
                    )
                    expected = "CANCELLED_SIGINT" if sig == __import__("signal").SIGINT else "CANCELLED_SIGTERM"
                    self.assertEqual(result["failure"], expected)
                    self.assertTrue(result["cleanup_verified"])
                    self.assertTrue(result["evidence_path"])
                    self.assertFalse(marker.exists())
                    self.assertEqual(json.loads(Path(result["evidence_path"]).read_text())["reason"], "failure")

    def test_protocol_success_markers_before_bootloader_are_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nprintf 'recv: 2356414c49442043524320307830360a (16)\\nfirmware successful written\\nbootloader detected\\nUPLOAD_GATE_DEVICE:0:0\\n'\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, wait_seconds=2, transfer_seconds=2, before_transfer=lambda *_: None)
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertEqual(result["failure"], "VALIDATION_MISSING_OR_INVALID")

    def test_failed_upload_retains_private_bounded_transcript_and_rx_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nprintf 'polling for bootloader\\nbootloader detected\\nUPLOAD_GATE_DEVICE:0:0\\nfailed to sync bootloader\\n'\nexit 1\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            evidence = Path(temp) / "evidence"
            evidence.mkdir(mode=0o700)
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, wait_seconds=2, transfer_seconds=2,
                                                evidence_root=evidence)
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertTrue(result["evidence_path"])
            artifact = Path(result["evidence_path"])
            self.assertTrue(artifact.is_file())
            self.assertEqual(artifact.stat().st_mode & 0o777, 0o600)
            record = json.loads(artifact.read_text())
            self.assertIn("failed to sync bootloader", record["transcript"])

    def test_cleanup_exception_still_persists_failure_evidence(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            executable = root / "fake-uploader"
            executable.write_text("#!/bin/sh\nprintf 'failed before bootloader\\n'\nexit 1\n")
            executable.chmod(0o755)
            image = root / "image.GCF"
            image.write_bytes(b"fixture")
            evidence = root / "evidence"
            with mock.patch("public_flash_protocol.stop_owned_group", side_effect=RuntimeError("cleanup proof failed")):
                with self.assertRaisesRegex(RuntimeError, "cleanup proof failed"):
                    release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image, 6,
                                               wait_seconds=2, transfer_seconds=2,
                                               before_transfer=lambda *_: None, evidence_root=evidence)
            artifacts = list(evidence.glob("run-*.json"))
            self.assertTrue(artifacts)
            self.assertIn("failed before bootloader", json.loads(artifacts[0].read_text())["transcript"])

    def test_uploader_receives_sealed_image_bytes_even_if_path_changes_before_spawn(self):
        import os
        import subprocess
        if __import__("platform").system() != "Linux":
            self.skipTest("Linux memfd is required")
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            executable = root / "fake-uploader"
            output = root / "uploaded.bin"
            executable.write_text("#!/usr/bin/python3\nimport pathlib, sys\n"
                                  f"pathlib.Path({str(output)!r}).write_bytes(pathlib.Path(sys.argv[-1]).read_bytes())\n"
                                  "print('bootloader detected')\n"
                                  "print('recv: 2356414c49442043524320307830360a (16)')\n"
                                  "print('firmware successful written')\n")
            executable.chmod(0o755)
            image = root / "image.GCF"
            image.write_bytes(b"verified image")
            original_spawn = subprocess.Popen
            def replace_before_spawn(command, *args, **kwargs):
                image.write_bytes(b"attacker replacement")
                return original_spawn(command, *args, **kwargs)
            release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image, 0x06,
                                       popen_factory=replace_before_spawn, wait_seconds=2,
                                       transfer_seconds=2, before_transfer=lambda *_: None,
                                       expected_image_sha256=hashlib.sha256(b"verified image").hexdigest())
            self.assertEqual(output.read_bytes(), b"verified image")

    def test_sigterm_cancels_and_reaps_fake_uploader_process_group(self):
        import subprocess
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            executable = root / "fake-uploader"
            executable.write_text("#!/bin/sh\nkill -TERM \"$PPID\"\nsleep 30\n")
            executable.chmod(0o755)
            image = root / "image.GCF"
            image.write_bytes(b"fixture")
            driver = root / "driver.py"
            driver.write_text(
                "import json, sys\n"
                f"sys.path.insert(0, {str(ROOT / 'tools')!r})\n"
                "import release_workflow as r\n"
                f"result = r.run_single_attempt({str(executable)!r}, '/dev/serial/by-id/synthetic', "
                f"{str(image)!r}, 6, wait_seconds=3, transfer_seconds=3, before_transfer=lambda *_: None)\n"
                "print(json.dumps(result))\n"
            )
            completed = subprocess.run([sys.executable, str(driver)], capture_output=True,
                                        text=True, timeout=5)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            result = json.loads(completed.stdout.strip())
            self.assertEqual(result["failure"], "CANCELLED_SIGTERM")
            self.assertTrue(result["cleanup_verified"])

    def test_runner_kills_setsid_descendant_before_claiming_cleanup(self):
        import os
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            child_file = root / "escaped.pid"
            nested_file = root / "nested.pid"
            executable = root / "fake-uploader"
            executable.write_text(f"#!/bin/sh\nsetsid sh -c 'sleep 30 & echo $! > {str(nested_file)!r}; wait' &\necho $! > {str(child_file)!r}\nsleep 0.1\nexit 1\n")
            executable.chmod(0o755)
            image = root / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                6, wait_seconds=2, transfer_seconds=2,
                                                before_transfer=lambda *_: None)
            pid = int(nested_file.read_text())
            try:
                state = Path(f"/proc/{pid}/stat").read_text().split(") ", 1)[1][0]
                alive = state != "Z"
            except (ProcessLookupError, FileNotFoundError):
                alive = False
            self.assertFalse(alive)
            self.assertTrue(result["cleanup_verified"])

    def test_single_attempt_runner_bounds_unterminated_uploader_output(self):
        with tempfile.TemporaryDirectory() as temp:
            executable = Path(temp) / "fake-uploader"
            executable.write_text("#!/bin/sh\nhead -c 70000 /dev/zero | tr '\\000' x\n")
            executable.chmod(0o755)
            image = Path(temp) / "image.GCF"
            image.write_bytes(b"fixture")
            result = release.run_single_attempt(executable, "/dev/serial/by-id/synthetic", image,
                                                0x06, wait_seconds=2, transfer_seconds=2, before_transfer=lambda *_: None)
            self.assertEqual(result["status"], "UNVERIFIED")
            self.assertEqual(result["failure"], "LINE_LIMIT")

    def test_bootloader_target_is_derived_from_validated_synthetic_serial(self):
        self.assertEqual(release.bootloader_device_for_serial("SYNTHETIC-001"),
                         "/dev/serial/by-id/usb-dresden_elektronik_ingenieurtechnik_GmbH_ConBee_II_SYNTHETIC-001-if00")
        for invalid in ("", "../SYNTHETIC-001", "SERIAL*", "SERIAL/OTHER"):
            with self.subTest(serial=invalid), self.assertRaises(ValueError):
                release.bootloader_device_for_serial(invalid)

    def test_reenumeration_accepts_only_one_path_for_the_same_synthetic_usb_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            first = Path(temp) / "app-device"
            second = Path(temp) / "boot-device"
            first.write_text("synthetic tty")
            second.symlink_to(first)
            identity = {"ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030",
                        "ID_MODEL": "ConBee_II_boot_probe", "ID_SERIAL_SHORT": "SYNTHETIC-001"}
            with mock.patch.object(release, "_identity", return_value=identity):
                result = release.verify_reenumerated_identity("SYNTHETIC-001", [str(first), str(second)])
                self.assertEqual(result, identity)
                third = Path(temp) / "other-device"
                third.write_text("other synthetic tty")
                with self.assertRaisesRegex(ValueError, "uniquely"):
                    release.verify_reenumerated_identity("SYNTHETIC-001", [str(first), str(third)])
                conflict = {**identity, "SYSFS_SERIAL": "FOREIGN-001", "SYSFS_VENDOR_ID": "1cf1",
                            "SYSFS_MODEL_ID": "0030", "SYSFS_PRODUCT": "ConBee II boot probe"}
                with mock.patch.object(release, "_identity", return_value=conflict):
                    with self.assertRaisesRegex(ValueError, "uniquely"):
                        release.verify_reenumerated_identity("SYNTHETIC-001", [str(first)])

    def test_uploader_manifest_must_be_complete_and_binary_executable(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            output = root / "gcfflasher-build-001"
            output.mkdir()
            binary = output / "GCFFlasher"
            binary.write_bytes(b"not-an-executable")
            manifest = output / "manifest.json"
            manifest.write_text(json.dumps({
                "format": 1,
                "source": {"url": release.SOURCES["gcfflasher"][0],
                           "commit": release.SOURCES["gcfflasher"][1],
                           "patch_sha256": release.sha256_file(ROOT / "patches/g1-single-attempt-flasher.patch")},
                "platform": "Linux x86_64",
                "options": {"USE_SNIFF": True, "USE_NET": False, "CMAKE_BUILD_TYPE": "Release"},
                "container_image_id": "sha256:" + "0" * 64,
                "sha256": hashlib.sha256(binary.read_bytes()).hexdigest(),
            }))
            with mock.patch.object(release, "CACHE", root):
                with self.assertRaisesRegex(ValueError, "executable|manifest"):
                    release.verify_native_uploader()

    def test_source_integrity_ignores_index_flags_and_rejects_extra_build_inputs(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp) / "source"
            root.mkdir()
            env = {**__import__("os").environ, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "Test",
                   "GIT_AUTHOR_EMAIL": "test@example.invalid", "GIT_COMMITTER_NAME": "Test",
                   "GIT_COMMITTER_EMAIL": "test@example.invalid"}
            release.subprocess.run(["git", "init", "-q", str(root)], check=True, env=env)
            tracked = root / "build-input.txt"
            tracked.write_text("pinned bytes\n")
            release.subprocess.run(["git", "-C", str(root), "add", "build-input.txt"], check=True, env=env)
            release.subprocess.run(["git", "-C", str(root), "commit", "-qm", "fixture"], check=True, env=env)
            revision = release.subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                                              capture_output=True, text=True, env=env).stdout.strip()
            release.verify_git_tree(root, revision)
            tracked.write_text("hidden modified bytes\n")
            release.subprocess.run(["git", "-C", str(root), "update-index", "--assume-unchanged", "build-input.txt"], check=True, env=env)
            with self.assertRaisesRegex(ValueError, "content|differs|modified"):
                release.verify_git_tree(root, revision)
            tracked.write_text("pinned bytes\n")
            (root / "ignored-injected.txt").write_text("unexpected input\n")
            with self.assertRaisesRegex(ValueError, "extra|untracked|input"):
                release.verify_git_tree(root, revision)

    def test_source_integrity_ignores_replace_refs_when_reading_pinned_git_objects(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            env = {**__import__("os").environ, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "Test",
                   "GIT_AUTHOR_EMAIL": "test@example.invalid", "GIT_COMMITTER_NAME": "Test",
                   "GIT_COMMITTER_EMAIL": "test@example.invalid"}
            release.subprocess.run(["git", "init", "-q", str(root)], check=True, env=env)
            tracked = root / "input.txt"
            tracked.write_text("pinned bytes\n")
            release.subprocess.run(["git", "-C", str(root), "add", "input.txt"], check=True, env=env)
            release.subprocess.run(["git", "-C", str(root), "commit", "-qm", "pinned"], check=True, env=env)
            revision = release.subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                                              capture_output=True, text=True, env=env).stdout.strip()
            tracked.write_text("replacement bytes\n")
            release.subprocess.run(["git", "-C", str(root), "commit", "-qam", "replacement"], check=True, env=env)
            replacement = release.subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                                                 capture_output=True, text=True, env=env).stdout.strip()
            release.subprocess.run(["git", "-C", str(root), "checkout", "-q", "--detach", revision],
                                   check=True, env=env)
            release.subprocess.run(["git", "-C", str(root), "replace", revision, replacement], check=True, env=env)
            self.assertEqual(tracked.read_text(), "pinned bytes\n")
            release.verify_git_tree(root, revision)

    def test_bootloader_target_rejects_conflicting_sysfs_identity_before_spawn(self):
        candidate = {
            "ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030", "ID_MODEL": "ConBee_II",
            "ID_SERIAL_SHORT": "SYNTHETIC-001", "SYSFS_VENDOR_ID": "1cf1",
            "SYSFS_MODEL_ID": "0030", "SYSFS_PRODUCT": "ConBee II",
            "SYSFS_SERIAL": "FOREIGN-001",
        }
        with mock.patch.object(release.Path, "exists", return_value=True), \
             mock.patch.object(release.Path, "is_symlink", return_value=False), \
             mock.patch.object(release, "_identity", return_value=candidate):
            with self.assertRaisesRegex(ValueError, "ambiguous|identity"):
                release.verify_bootloader_target("/dev/serial/by-id/app-SYNTHETIC-001",
                                                 "SYNTHETIC-001", {"SYSFS_PRODUCT": "Thread RCP [ConBee II]"})

    def test_bootloader_authorization_rejects_udev_only_identity(self):
        identity = {"ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030",
                    "ID_MODEL": "ConBee_II", "ID_SERIAL_SHORT": "SYNTHETIC-001"}
        with mock.patch.object(release, "_identity", return_value=identity):
            with self.assertRaisesRegex(ValueError, "sysfs and udev"):
                release.verify_active_bootloader("/synthetic/tty", "SYNTHETIC-001")

    def test_application_flash_waits_for_same_serial_bootloader_coldplug(self):
        selected = "/dev/serial/by-id/thread-SYNTHETIC-001"
        serial = "SYNTHETIC-001"
        expected = release.bootloader_device_for_serial(serial)
        source_usb = "/sys/devices/pci0000:00/usb3/3-1"
        source = {"SYSFS_PRODUCT": "Thread RCP [ConBee II]", "SYSFS_USB_PATH": source_usb,
                  "SYSFS_SERIAL": serial, "SYSFS_VENDOR_ID": "1cf1", "SYSFS_MODEL_ID": "0030"}
        state = {"application_present": True}
        def path_exists(path):
            if str(path) == selected:
                return state["application_present"]
            if str(path) == expected:
                return not state["application_present"]
            return False
        def identity(path):
            return (source if path == selected else {
                "SYSFS_PRODUCT": "ConBee II", "SYSFS_USB_PATH": source_usb,
                "SYSFS_SERIAL": serial, "SYSFS_VENDOR_ID": "1cf1", "SYSFS_MODEL_ID": "0030",
                "ID_SERIAL_SHORT": serial, "ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030",
            })
        with mock.patch.object(release.Path, "exists", new=path_exists), \
             mock.patch.object(release.Path, "is_symlink", new=lambda _path: False), \
             mock.patch.object(release.Path, "glob", new=lambda _path, _pattern: [release.Path(expected)]), \
             mock.patch.object(release, "_identity", side_effect=identity), \
             mock.patch.object(release, "verify_bootloader_target", return_value=expected), \
             mock.patch.object(release.time, "sleep", side_effect=lambda _seconds: state.update(application_present=False)):
            self.assertEqual(release.wait_for_bootloader_target(selected, serial, source, timeout=2), expected)

    def test_application_flash_rejects_bootloader_reenumerated_on_another_usb_port(self):
        selected = "/dev/serial/by-id/thread-SYNTHETIC-001"
        serial = "SYNTHETIC-001"
        expected = release.bootloader_device_for_serial(serial)
        source = {"SYSFS_PRODUCT": "Thread RCP [ConBee II]", "SYSFS_USB_PATH": "/sys/usb/3-1",
                  "SYSFS_SERIAL": "SYNTHETIC-001", "SYSFS_VENDOR_ID": "1cf1", "SYSFS_MODEL_ID": "0030",
                  "ID_MODEL": "Thread_RCP_[ConBee_II]", "ID_SERIAL_SHORT": "SYNTHETIC-001"}
        boot = {"SYSFS_PRODUCT": "ConBee II", "SYSFS_USB_PATH": "/sys/usb/3-2",
                "SYSFS_SERIAL": serial, "SYSFS_VENDOR_ID": "1cf1", "SYSFS_MODEL_ID": "0030",
                "ID_SERIAL_SHORT": serial, "ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030"}
        with mock.patch.object(release.Path, "exists", new=lambda path: str(path) == expected), \
             mock.patch.object(release.Path, "is_symlink", new=lambda _path: False), \
             mock.patch.object(release.Path, "glob", new=lambda _path, _pattern: [release.Path(expected)]), \
             mock.patch.object(release, "_identity", return_value=boot), \
             mock.patch.object(release, "verify_bootloader_target", return_value=expected):
            with self.assertRaisesRegex(ValueError, "different USB port"):
                release.wait_for_bootloader_target(selected, serial, source, timeout=2)

    def test_application_bootloader_coldplug_wait_is_cancellable(self):
        selected = "/dev/serial/by-id/thread-SYNTHETIC-001"
        source = {"SYSFS_PRODUCT": "Thread RCP [ConBee II]", "SYSFS_USB_PATH": "/sys/usb/3-1",
                  "SYSFS_SERIAL": "SYNTHETIC-001", "SYSFS_VENDOR_ID": "1cf1", "SYSFS_MODEL_ID": "0030",
                  "ID_MODEL": "Thread_RCP_[ConBee_II]", "ID_SERIAL_SHORT": "SYNTHETIC-001"}
        handlers = {}
        def install_handler(signum, handler):
            previous = handlers.get(signum, mock.sentinel.previous)
            handlers[signum] = handler
            return previous
        def cancel(_seconds):
            handlers[release.signal.SIGINT](release.signal.SIGINT, None)
        with mock.patch.object(release.Path, "exists", new=lambda _path: True), \
             mock.patch.object(release.Path, "is_symlink", new=lambda _path: False), \
             mock.patch.object(release, "_identity", return_value=source), \
             mock.patch.object(release.signal, "signal", side_effect=install_handler), \
             mock.patch.object(release.time, "sleep", side_effect=cancel):
            with self.assertRaisesRegex(ValueError, "cancelled by SIGINT"):
                release.wait_for_bootloader_target(selected, "SYNTHETIC-001", source, timeout=2)

    def test_source_integrity_recurses_into_exact_pinned_submodule(self):
        with tempfile.TemporaryDirectory() as temp:
            base = Path(temp)
            env = {**__import__("os").environ, "GIT_CONFIG_NOSYSTEM": "1",
                   "GIT_CONFIG_GLOBAL": "/dev/null", "GIT_AUTHOR_NAME": "Test",
                   "GIT_AUTHOR_EMAIL": "test@example.invalid", "GIT_COMMITTER_NAME": "Test",
                   "GIT_COMMITTER_EMAIL": "test@example.invalid"}
            sub = base / "tinyusb"
            sub.mkdir()
            release.subprocess.run(["git", "init", "-q", str(sub)], check=True, env=env)
            (sub / "upstream.txt").write_text("pinned submodule bytes\n")
            release.subprocess.run(["git", "-C", str(sub), "add", "."], check=True, env=env)
            release.subprocess.run(["git", "-C", str(sub), "commit", "-qm", "submodule"], check=True, env=env)
            subrevision = release.subprocess.run(["git", "-C", str(sub), "rev-parse", "HEAD"], check=True,
                                                 capture_output=True, text=True, env=env).stdout.strip()
            root = base / "root"
            root.mkdir()
            release.subprocess.run(["git", "init", "-q", str(root)], check=True, env=env)
            release.subprocess.run(["git", "-c", "protocol.file.allow=always", "-C", str(root),
                                    "submodule", "add", str(sub), "third_party/tinyusb"], check=True, env=env)
            release.subprocess.run(["git", "-C", str(root), "commit", "-qm", "root"], check=True, env=env)
            revision = release.subprocess.run(["git", "-C", str(root), "rev-parse", "HEAD"], check=True,
                                              capture_output=True, text=True, env=env).stdout.strip()
            release.verify_git_tree(root, revision, {"third_party/tinyusb": subrevision})

    def test_corrupt_existing_toolchain_extraction_is_rejected_against_archive(self):
        import io
        import tarfile
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            archive = root / "toolchain.tar.bz2"
            payload = b"pinned compiler bytes"
            with tarfile.open(archive, "w:bz2") as tar:
                info = tarfile.TarInfo("gcc-arm-none-eabi-10.3-2021.10/bin/arm-none-eabi-gcc")
                info.size = len(payload)
                info.mode = 0o755
                tar.addfile(info, io.BytesIO(payload))
            destination = root / "toolchains/gcc-arm-none-eabi-10.3-2021.10"
            compiler = destination / "bin/arm-none-eabi-gcc"
            compiler.parent.mkdir(parents=True)
            compiler.write_bytes(b"not a compiler")
            with mock.patch.object(release, "CACHE", root), \
                 mock.patch.object(release, "TOOLCHAIN_SHA256", hashlib.sha256(archive.read_bytes()).hexdigest()), \
                 mock.patch.object(release, "TOOLCHAIN_SIZE", archive.stat().st_size):
                with self.assertRaisesRegex(ValueError, "toolchain|extraction|content"):
                    release._extract_toolchain(archive)
                __import__("shutil").rmtree(destination)
                self.assertEqual(release._extract_toolchain(archive), destination)
                self.assertEqual(compiler.read_bytes(), payload)
                compiler.write_bytes(b"changed after validation")
                with self.assertRaisesRegex(ValueError, "content"):
                    release._extract_toolchain(archive)

    def test_native_probe_harness_matches_patch_except_host_boot_flag_read(self):
        patch = (ROOT / "patches/bootprobe-source.diff").read_text()
        marker = "diff --git c/src/BootProbe/main.c w/src/BootProbe/main.c\n"
        source_diff = patch.split(marker, 1)[1].split("\ndiff --git ", 1)[0]
        source = "\n".join(line[1:] for line in source_diff.splitlines()
                            if line.startswith("+") and not line.startswith("+++")) + "\n"
        source = source.replace("snapshot.boot_flag = *(volatile uint8_t *)0x4fff;",
                                "snapshot.boot_flag = host_boot_flag_read();")
        harness = (ROOT / "tests/native/bootprobe/probe_test.c").read_text()
        self.assertEqual(harness, source)

    def test_native_test_runs_the_inspected_immutable_builder_image_id(self):
        image_id = "sha256:" + "a" * 64
        completed = mock.Mock(returncode=0, stdout="", stderr="")
        with tempfile.TemporaryDirectory() as temp, \
             mock.patch.object(release, "CACHE", Path(temp)), \
             mock.patch.object(release, "_build_builder_image", return_value=image_id) as build, \
             mock.patch.object(release.subprocess, "run", return_value=completed) as run:
            release.test_native()
        build.assert_called_once_with()
        command = run.call_args.args[0]
        self.assertIn(image_id, command)
        self.assertNotIn(release.BUILDER_IMAGE, command)

    def test_cached_download_must_match_pinned_size_and_hash(self):
        with tempfile.TemporaryDirectory() as temp:
            cached = Path(temp) / "input.bin"
            data = b"pinned bytes"
            cached.write_bytes(data)
            self.assertEqual(release.verify_cached_file(
                cached, hashlib.sha256(data).hexdigest(), len(data)), cached
            )
            with self.assertRaisesRegex(ValueError, "SHA256"):
                release.verify_cached_file(cached, "0" * 64, len(data))
            with self.assertRaisesRegex(ValueError, "size"):
                release.verify_cached_file(cached, hashlib.sha256(data).hexdigest(), len(data) + 1)

    def test_acquire_never_replaces_existing_corrupt_cache_bytes(self):
        with tempfile.TemporaryDirectory() as temp:
            cached = Path(temp) / "input.bin"
            cached.write_bytes(b"keep these bytes")
            with self.assertRaisesRegex(ValueError, "SHA256"):
                release.acquire("https://invalid.example/input", cached, "0" * 64)
            self.assertEqual(cached.read_bytes(), b"keep these bytes")

    def test_acquire_accepts_verified_regular_file_in_release_cache_without_network(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / ".cache" / "release"
            cached = cache / "downloads/resultBTL.bin"
            cached.parent.mkdir(parents=True)
            data = b"pinned firmware bytes"
            cached.write_bytes(data)
            with mock.patch.object(release, "ROOT", root), mock.patch.object(release, "CACHE", cache), \
                    mock.patch.object(release.urllib.request, "urlopen") as urlopen:
                result = release.acquire("https://invalid.example/input", cached,
                                         hashlib.sha256(data).hexdigest(), len(data))
            self.assertEqual(result, cached)
            self.assertEqual(result.read_bytes(), data)
            urlopen.assert_not_called()

    def test_release_cache_root_symlink_is_rejected(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            outside = root / "outside"
            outside.mkdir()
            cache_parent = root / ".cache"
            cache_parent.symlink_to(outside, target_is_directory=True)
            cache = cache_parent / "release"
            with mock.patch.object(release, "ROOT", root), mock.patch.object(release, "CACHE", cache):
                with self.assertRaisesRegex(ValueError, "symlink"):
                    release.prepare_cache()
            self.assertEqual(list(outside.iterdir()), [])

    def test_build_directory_symlink_is_rejected_before_foreign_directory_write(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            cache = root / ".cache" / "release"
            builds = cache / "builds"
            foreign = root / "foreign-builds"
            cache.mkdir(parents=True)
            foreign.mkdir()
            builds.symlink_to(foreign, target_is_directory=True)
            with mock.patch.object(release, "ROOT", root), mock.patch.object(release, "CACHE", cache):
                with self.assertRaisesRegex(ValueError, "unsafe"):
                    release._new_build_directory()
            self.assertEqual(list(foreign.iterdir()), [])

    def test_fixture_entrypoint_rejects_cache_ancestor_symlink_before_acquisition(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            outside = root / "outside"
            outside.mkdir()
            (root / ".cache").symlink_to(outside, target_is_directory=True)
            cache = root / ".cache" / "release"
            with mock.patch.object(release, "ROOT", root), mock.patch.object(release, "CACHE", cache), \
                    mock.patch.object(release, "acquire", side_effect=AssertionError("acquisition started")):
                with self.assertRaisesRegex(ValueError, "symlink"):
                    release.test_fixtures()
            self.assertEqual(list(outside.iterdir()), [])

    def test_public_key_extraction_requires_pinned_rom_and_fixed_known_answer(self):
        with tempfile.TemporaryDirectory() as temp:
            rom = Path(temp) / "resultBTL.bin"
            rom.write_bytes(bytes(release.KEY_OFFSET) + release.PUBLIC_KEY + bytes(
                release.BOOTLOADER_SIZE - release.KEY_OFFSET - len(release.PUBLIC_KEY)
            ))
            output = Path(temp) / "key.bin"
            with self.assertRaisesRegex(ValueError, "SHA256"):
                release.extract_public_type1_key(rom, output)
            data = rom.read_bytes()
            with mock.patch.object(release, "BOOTLOADER_SHA256", hashlib.sha256(data).hexdigest()):
                self.assertEqual(release.extract_public_type1_key(rom, output), release.PUBLIC_KEY)
                self.assertEqual(output.read_bytes(), release.PUBLIC_KEY)
                output.write_bytes(b"corrupt cache")
                with self.assertRaisesRegex(ValueError, "cached key"):
                    release.extract_public_type1_key(rom, output)

    def test_flash_preflight_requires_exact_confirmation_recovery_and_conbee_identity(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            image = root / "bootprobe.GCF"
            recovery = root / "official.GCF"
            image_bytes = b"candidate image"
            image.write_bytes(image_bytes)
            recovery_bytes = bytes(release.OFFICIAL_RECOVERY_SIZE)
            recovery.write_bytes(recovery_bytes)
            digest = hashlib.sha256(image_bytes).hexdigest()
            identity = {
                "ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030",
                "ID_MODEL": "ConBee II", "ID_SERIAL_SHORT": "TEST123",
            }
            with self.assertRaisesRegex(ValueError, "provenance"):
                release.validate_flash_request(
                    image, recovery, "/dev/serial/by-id/test", digest, identity,
                    official_recovery_sha256=hashlib.sha256(recovery_bytes).hexdigest(),
                    require_provenance=True,
                )
            self.assertEqual(release.validate_flash_request(
                image, recovery, "/dev/serial/by-id/test", digest, identity,
                official_recovery_sha256=hashlib.sha256(recovery_bytes).hexdigest()
            )["image_sha256"], digest)
            for model in ("ConBee II boot probe", "Thread RCP [ConBee II]"):
                with self.subTest(model=model):
                    self.assertEqual(release.validate_flash_request(
                        image, recovery, "/dev/serial/by-id/test", digest,
                        {**identity, "ID_MODEL": model.replace(" ", "_")},
                        official_recovery_sha256=hashlib.sha256(recovery_bytes).hexdigest()
                    )["serial"], "TEST123")
            with self.assertRaisesRegex(ValueError, "identity"):
                release.validate_flash_request(image, recovery, "/dev/serial/by-id/test", digest,
                                               {**identity, "ID_MODEL": "ConBee_II_boot_probe_clone"},
                                               official_recovery_sha256=hashlib.sha256(recovery_bytes).hexdigest())
            for bad_identity in ({**identity, "ID_MODEL_ID": "0001"}, {}):
                with self.subTest(identity=bad_identity), self.assertRaises(ValueError):
                    release.validate_flash_request(
                        image, recovery, "/dev/serial/by-id/test", digest, bad_identity,
                        official_recovery_sha256=hashlib.sha256(recovery_bytes).hexdigest()
                    )
            with self.assertRaisesRegex(ValueError, "confirmation"):
                release.validate_flash_request(
                    image, recovery, "/dev/serial/by-id/test", "0" * 64, identity,
                    official_recovery_sha256=hashlib.sha256(recovery_bytes).hexdigest()
                )
            recovery.write_bytes(b"not official")
            with self.assertRaisesRegex(ValueError, "size"):
                release.validate_flash_request(
                    image, recovery, "/dev/serial/by-id/test", digest, identity,
                    official_recovery_sha256=hashlib.sha256(recovery_bytes).hexdigest()
                )

    def test_bootprobe_flash_requires_matching_pinned_build_manifest(self):
        with tempfile.TemporaryDirectory() as temp:
            image = Path(temp) / "probe.GCF"
            import type1_encoder
            raw_bytes = (0x20008000).to_bytes(4, "little") + (0x5009).to_bytes(4, "little")
            raw_bytes += bytes(range(8, 32))
            image.write_bytes(type1_encoder.pack_type1(raw_bytes))
            raw = Path(temp) / "probe.raw.bin"
            raw.write_bytes(raw_bytes)
            digest = hashlib.sha256(image.read_bytes()).hexdigest()
            manifest = Path(temp) / "manifest.json"
            metadata = {
                "format": 1,
                "target": "USB-only ConBee II BootProbe (experimental)",
                "gcf": {"file": "probe.GCF", "sha256": digest, "size": image.stat().st_size},
                "source": {
                    "url": release.SOURCES["radio"][0],
                    "commit": release.SOURCES["radio"][1],
                    "submodules": release.SUBMODULES,
                    "patch_sha256": release.sha256_file(ROOT / "patches/bootprobe-source.diff"),
                },
                "toolchain": {"url": release.TOOLCHAIN_URL, "sha256": release.TOOLCHAIN_SHA256,
                              "version": release.TOOLCHAIN_VERSION},
                "source_date_epoch": release.SOURCE_DATE_EPOCH,
                "public_key": {"url": release.BOOTLOADER_URL, "rom_sha256": release.BOOTLOADER_SHA256,
                               "offset": f"0x{release.KEY_OFFSET:x}",
                               "key_sha256": hashlib.sha256(release.PUBLIC_KEY).hexdigest()},
                "container": {"base": release.BUILDER_BASE, "image": release.BUILDER_IMAGE,
                              "image_id": "sha256:" + "0" * 64,
                              "apt_snapshot": "20261010T000000Z", "packages": release.BUILDER_PACKAGES,
                              "containerfile_sha256": release.sha256_file(ROOT / "container/Containerfile"),
                              "build_script_sha256": release.sha256_file(ROOT / "container/build-bootprobe.sh")},
                "encoder_sha256": release.sha256_file(ROOT / "tools/type1_encoder.py"),
                "raw_image": {"file": raw.name, "size": len(raw_bytes), "sha256": hashlib.sha256(raw_bytes).hexdigest()},
            }
            manifest.write_text(json.dumps(metadata))
            self.assertEqual(release.validate_bootprobe_provenance(image, manifest), digest)
            metadata["source"]["commit"] = "0" * 40
            manifest.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, "pinned source"):
                release.validate_bootprobe_provenance(image, manifest)

    def test_bootprobe_provenance_rejects_non_gcf_and_raw_path_escape(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            image = root / "probe.GCF"
            raw = root / "probe.raw.bin"
            manifest = root / "manifest.json"
            image.write_bytes(b"probe")
            raw_bytes = (0x20008000).to_bytes(4, "little") + (0x5009).to_bytes(4, "little") + bytes(range(8, 32))
            raw.write_bytes(raw_bytes)
            metadata = {
                "format": 1, "target": "USB-only ConBee II BootProbe",
                "gcf": {"file": image.name, "sha256": hashlib.sha256(b"probe").hexdigest(), "size": 5},
                "source": {"url": release.SOURCES["radio"][0], "commit": release.SOURCES["radio"][1],
                           "submodules": release.SUBMODULES,
                           "patch_sha256": release.sha256_file(ROOT / "patches/bootprobe-source.diff")},
                "toolchain": {"url": release.TOOLCHAIN_URL, "sha256": release.TOOLCHAIN_SHA256,
                              "version": release.TOOLCHAIN_VERSION},
                "source_date_epoch": release.SOURCE_DATE_EPOCH,
                "public_key": {"url": release.BOOTLOADER_URL, "rom_sha256": release.BOOTLOADER_SHA256,
                               "offset": f"0x{release.KEY_OFFSET:x}",
                               "key_sha256": hashlib.sha256(release.PUBLIC_KEY).hexdigest()},
                "container": {"base": release.BUILDER_BASE, "image": release.BUILDER_IMAGE,
                              "image_id": "sha256:" + "0" * 64,
                              "apt_snapshot": "20261010T000000Z", "packages": release.BUILDER_PACKAGES,
                              "containerfile_sha256": release.sha256_file(ROOT / "container/Containerfile"),
                              "build_script_sha256": release.sha256_file(ROOT / "container/build-bootprobe.sh")},
                "encoder_sha256": release.sha256_file(ROOT / "tools/type1_encoder.py"),
                "raw_image": {"file": raw.name, "size": len(raw_bytes), "sha256": hashlib.sha256(raw_bytes).hexdigest()},
            }
            manifest.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, "manifest|GCF|type1"):
                release.validate_bootprobe_provenance(image, manifest)
            metadata["raw_image"]["file"] = "../outside.raw"
            manifest.write_text(json.dumps(metadata))
            with self.assertRaisesRegex(ValueError, "manifest|GCF|raw"):
                release.validate_bootprobe_provenance(image, manifest)

    def test_flash_dry_run_never_starts_uploader_and_explicit_mode_does(self):
        with mock.patch.object(release, "verify_native_uploader", return_value=Path("/local/GCFFlasher")), \
             mock.patch.object(release, "_identity", return_value={"ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030", "ID_MODEL": "Thread_RCP_[ConBee_II]", "ID_SERIAL_SHORT": "SYNTHETIC-001"}), \
             mock.patch.object(release, "validate_bootprobe_provenance", return_value="a" * 64), \
             mock.patch.object(release, "verify_cached_file"), \
             mock.patch.object(release, "validate_flash_request", return_value={"image_sha256": "a" * 64, "serial": "SYNTHETIC-001", "device": "/dev/serial/by-id/test", "recovery_sha256": "b" * 64}), \
             mock.patch.object(release, "verify_bootloader_target", return_value="/dev/serial/by-id/bootloader-SYNTHETIC-001"), \
             mock.patch.object(release, "wait_for_bootloader_target", return_value="/dev/serial/by-id/bootloader-SYNTHETIC-001") as bootloader_wait, \
             mock.patch.object(release, "verify_active_bootloader"), \
             mock.patch.object(release, "wait_for_reenumerated_identity"), \
             mock.patch.object(release, "run_single_attempt", return_value={"status": "UPLOADER_REPORTED_SUCCESS", "failure": None}), \
             mock.patch.object(release.Path, "read_bytes", return_value=bytes(13) + b"\x06"), \
             mock.patch.object(release.subprocess, "run") as run:
            code = release.main(["flash-build", "--device", "/dev/serial/by-id/test", "--image", "probe.GCF",
                                 "--confirm-sha256", "a" * 64, "--recovery-image", "official.GCF", "--manifest", "manifest.json"])
            self.assertEqual(code, 0)
            self.assertEqual(release.run_single_attempt.call_count, 1)
            bootloader_wait.assert_called_once()
            run.assert_not_called()
            code = release.main(["flash-build", "--device", "/dev/serial/by-id/test", "--image", "probe.GCF",
                                 "--confirm-sha256", "a" * 64, "--recovery-image", "official.GCF",
                                 "--manifest", "manifest.json", "--dry-run"])
            self.assertEqual(code, 0)
            run.assert_not_called()
            code = release.main(["flash-build", "--device", "/dev/serial/by-id/test", "--image", "probe.GCF",
                                 "--confirm-sha256", "a" * 64, "--recovery-image", "official.GCF",
                                 "--manifest", "manifest.json"])
            self.assertEqual(code, 0)
            self.assertEqual(release.run_single_attempt.call_count, 2)

    def test_official_restoration_uses_same_bounded_runner_with_pinned_crc(self):
        with mock.patch.object(release, "verify_native_uploader", return_value=Path("/local/GCFFlasher")), \
             mock.patch.object(release, "_identity", return_value={"ID_VENDOR_ID": "1cf1", "ID_MODEL_ID": "0030", "ID_MODEL": "ConBee_II", "ID_SERIAL_SHORT": "SYNTHETIC-001"}), \
             mock.patch.object(release, "verify_cached_file"), \
             mock.patch.object(release, "validate_flash_request", return_value={"image_sha256": release.OFFICIAL_RECOVERY_SHA256, "serial": "SYNTHETIC-001", "device": "/dev/serial/by-id/bootloader", "recovery_sha256": release.OFFICIAL_RECOVERY_SHA256}), \
             mock.patch.object(release, "verify_bootloader_target", return_value="/dev/serial/by-id/bootloader"), \
             mock.patch.object(release, "verify_active_bootloader"), \
             mock.patch.object(release, "wait_for_reenumerated_identity"), \
             mock.patch.object(release, "run_single_attempt", return_value={"status": "UPLOADER_REPORTED_SUCCESS", "failure": None}) as runner, \
             mock.patch.object(release.Path, "read_bytes", return_value=bytes(13) + b"\x73"):
            code = release.main(["flash-official", "--device", "/dev/serial/by-id/bootloader",
                                 "--image", ".cache/release/official.GCF",
                                 "--confirm-sha256", release.OFFICIAL_RECOVERY_SHA256,
                                 "--recovery-image", ".cache/release/official.GCF"])
            self.assertEqual(code, 0)
            self.assertEqual(runner.call_args.args[1], "/dev/serial/by-id/bootloader")
            self.assertEqual(runner.call_args.args[3], 0x73)

    def test_official_hash_mismatch_fails_before_device_or_uploader_inspection(self):
        with mock.patch.object(release, "verify_native_uploader") as uploader, \
             mock.patch.object(release, "_identity") as identity:
            code = release.main(["flash-official", "--device", "/dev/serial/by-id/unused",
                                 "--image", "not-opened.GCF", "--confirm-sha256", "0" * 64,
                                 "--recovery-image", "not-opened.GCF", "--dry-run"])
            self.assertEqual(code, 2)
            uploader.assert_not_called()
            identity.assert_not_called()

    def test_missing_bootprobe_image_fails_before_device_or_uploader_inspection(self):
        with mock.patch.object(release, "verify_native_uploader") as uploader, \
             mock.patch.object(release, "_identity") as identity:
            code = release.main(["flash-build", "--device", "/dev/serial/by-id/unused",
                                 "--image", "/tmp/no-such-bootprobe.GCF", "--confirm-sha256", "0" * 64,
                                 "--recovery-image", "/tmp/no-such-recovery.GCF",
                                 "--manifest", "/tmp/no-such-manifest.json", "--dry-run"])
            self.assertEqual(code, 2)
            uploader.assert_not_called()
            identity.assert_not_called()


if __name__ == "__main__":
    unittest.main()
