import unittest
from openquickshare.key_derivation import hkdf_sha256, derive_auth_secret

class KeyDerivationTests(unittest.TestCase):
    def test_hkdf_known_vector(self):
        ikm = bytes.fromhex('0b' * 22)
        salt = bytes.fromhex('000102030405060708090a0b0c')
        info = bytes.fromhex('f0f1f2f3f4f5f6f7f8f9')
        expected = bytes.fromhex('3cb25f25faacd57a90434f64d0362f2a2d2d0a90cf1a5a4c5db02d56ecc4c5bf34007208d5b887185865')
        self.assertEqual(hkdf_sha256(ikm, salt, info, 42), expected)

    def test_invalid_handshake(self):
        with self.assertRaises(ValueError): derive_auth_secret(b'', b'a', b'b')
