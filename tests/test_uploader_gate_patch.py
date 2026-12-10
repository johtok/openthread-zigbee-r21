"""Guard the patched GCF state machine's fail-closed authorization branch."""

from pathlib import Path
import unittest


ROOT = Path(__file__).resolve().parents[1]


class UploaderGatePatchTests(unittest.TestCase):
    def test_builder_installs_and_records_python_for_occupied_pty_test(self):
        containerfile = (ROOT / "container/Containerfile").read_text(encoding="utf-8")
        uploader_test = (ROOT / "container/test-uploader.sh").read_text(encoding="utf-8")

        self.assertRegex(uploader_test, r"(?m)^python3\s+/tests/occupied_pty\.py\b")
        install = containerfile.split("apt-get install -y --no-install-recommends", 1)[1].split(
            "&& rm -rf /var/lib/apt/lists/*", 1
        )[0]
        self.assertRegex(install, r"(?m)\s+python3\s*\\")
        self.assertIn("dpkg-query -W -f='${Version}\\n' python3", containerfile)
        self.assertIn("/usr/local/share/builder-python3-version", containerfile)

    def test_occupied_pty_uses_installed_binary_and_explicit_official_fixture(self):
        uploader_test = (ROOT / "container/test-uploader.sh").read_text(encoding="utf-8")
        occupied_pty = (ROOT / "tests/native/uploader/occupied_pty.py").read_text(encoding="utf-8")
        workflow = (ROOT / "tools/release_workflow.py").read_text(encoding="utf-8")
        test_uploader = workflow.split("def test_uploader(", 1)[1].split("\ndef ", 1)[0]

        self.assertRegex(
            uploader_test,
            r"(?m)^python3\s+/tests/occupied_pty\.py\s+/out/GCFFlasher-test\s+/fixture\.GCF$",
        )
        self.assertIn("--tmpfs", test_uploader)
        self.assertIn('"/sys:ro,nosuid,nodev,noexec,size=64k"', test_uploader)
        self.assertIn('target=/fixture.GCF,ro=true', test_uploader)
        self.assertIn("verify_cached_file(fixture, OFFICIAL_RECOVERY_SHA256, OFFICIAL_RECOVERY_SIZE)", test_uploader)
        self.assertIn('"fixture_sha256": sha256_file(fixture)', test_uploader)
        self.assertRegex(occupied_pty, r"(?s)len\(sys\.argv\) != 3.*?\"-f\",\s+sys\.argv\[2\]")
        self.assertNotIn('"/dev/null"', occupied_pty)

    def test_container_copy_sources_are_present_in_the_context_whitelist(self):
        container_dir = ROOT / "container"
        containerfile = (container_dir / "Containerfile").read_text(encoding="utf-8")
        ignore_entries = set(
            (container_dir / ".containerignore").read_text(encoding="utf-8").splitlines()
        )

        copy_sources = []
        for line in containerfile.splitlines():
            fields = line.split()
            if not fields or fields[0] != "COPY":
                continue
            source_index = 1
            while fields[source_index].startswith("--"):
                source_index += 1
            self.assertEqual(len(fields), source_index + 2, f"COPY must have one literal source: {line}")
            source = fields[source_index]
            self.assertNotRegex(source, r"[*?\[\]]", f"COPY source must be literal: {line}")
            copy_sources.append(source)

        self.assertTrue(copy_sources, "Containerfile must contain COPY sources")
        for source in copy_sources:
            with self.subTest(source=source):
                self.assertIn(f"!{source}", ignore_entries)
                self.assertTrue((container_dir / source).is_file())

    def test_opened_tty_gate_is_in_connect_before_return_to_gcf(self):
        patch = (ROOT / "patches/g1-single-attempt-flasher.patch").read_text(encoding="utf-8")
        start = patch.index("diff --git i/main_posix.c w/main_posix.c")
        source = patch[start:]
        connect = source.split("@@ -219", 1)[1].split("\n", 1)[1].split("\n@@", 1)[0]
        statements = (
            "PL_RequireUploadAuthorization() != GCF_SUCCESS",
            "close(platform.fd);",
            "platform.fd = 0;",
            "return GCF_FAILED;",
            "return GCF_SUCCESS;",
        )
        cursor = 0
        for statement in statements:
            cursor = connect.find(statement, cursor)
            self.assertGreaterEqual(cursor, 0, f"missing or reordered PL_Connect gate statement: {statement}")
            cursor += len(statement)
        gcf_start = patch.index("diff --git i/gcf.c w/gcf.c")
        gcf_end = patch.index("diff --git i/gcf.h w/gcf.h")
        self.assertNotIn("PL_RequireUploadAuthorization", patch[gcf_start:gcf_end])


if __name__ == "__main__":
    unittest.main()
