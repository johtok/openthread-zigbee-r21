import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("fetch_type1_key", ROOT / "tools" / "fetch_type1_key.py")
mod = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(mod)


class FetchType1KeyTests(unittest.TestCase):
    def test_rejects_wrong_size(self):
        with self.assertRaisesRegex(ValueError, "size"):
            mod.extract_and_verify_key(b"\x00" * 100)

    def test_rejects_wrong_sha256(self):
        with self.assertRaisesRegex(ValueError, "SHA-256"):
            mod.extract_and_verify_key(b"\x00" * mod.BOOTLOADER_SIZE)

    def test_xtea_kat_matches_known_key(self):
        key = bytes.fromhex("4335df8978198828ad2cf2446ffe01ae")
        self.assertEqual(mod._xtea_encrypt_block(b"ConBee I", key), bytes.fromhex("83535f6d22b5084f"))


if __name__ == "__main__":
    unittest.main()
