import tempfile
import unittest
from pathlib import Path
from image_crypto import encrypt_bytes, decrypt_bytes, run_file

class TestCrypto(unittest.TestCase):
    def test_roundtrip(self):
        content = b"example image bytes"
        a = encrypt_bytes(content, "learning-demo")
        b = encrypt_bytes(content, "learning-demo")
        self.assertNotEqual(a, b)
        self.assertEqual(decrypt_bytes(a, "learning-demo"), content)
    def test_wrong_password(self):
        data = encrypt_bytes(b"sample", "first")
        with self.assertRaises(ValueError):
            decrypt_bytes(data, "wrong")
    def test_tampering(self):
        data = bytearray(encrypt_bytes(b"sample", "test"))
        data[-1] ^= 1
        with self.assertRaises(ValueError):
            decrypt_bytes(bytes(data), "test")
    def test_no_overwrite(self):
        with tempfile.TemporaryDirectory() as folder:
            root = Path(folder)
            source, encrypted, output = root/"a.png", root/"a.imgvault", root/"b.png"
            source.write_bytes(b"image bytes")
            run_file("encrypt", source, encrypted, "test")
            run_file("decrypt", encrypted, output, "test")
            self.assertEqual(output.read_bytes(), source.read_bytes())
            with self.assertRaises(FileExistsError):
                run_file("decrypt", encrypted, output, "test")
    def test_invalid_header(self):
        with self.assertRaises(ValueError):
            decrypt_bytes(b"invalid", "test")

if __name__ == "__main__":
    unittest.main()
