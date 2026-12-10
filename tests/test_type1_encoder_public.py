import importlib.util
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SPEC = importlib.util.spec_from_file_location("public_type1", ROOT / "tools" / "type1_encoder.py")
encoder = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(encoder)


class PublicEncoderTests(unittest.TestCase):
    def test_fixed_public_key_known_answer_and_round_trip(self):
        ciphertext = bytes.fromhex("83535f6d22b5084f")
        self.assertEqual(encoder.encode_block(b"ConBee I"), ciphertext)
        self.assertEqual(encoder.decode_block(ciphertext), b"ConBee I")

    def test_tail_bytes_are_preserved_and_no_key_override_is_exposed(self):
        payload = b"0123456789abc"
        encoded = encoder.encode_payload(payload)
        self.assertEqual(encoded[-5:], payload[-5:])
        self.assertEqual(encoder.decode_payload(encoded), payload)
        with self.assertRaises(TypeError):
            encoder.encode_block(b"ConBee I", key=bytes(16))


if __name__ == "__main__":
    unittest.main()
