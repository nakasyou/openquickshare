import io
import os
import unittest
from cryptography.exceptions import InvalidTag
from openquickshare.cloud_crypto import encrypt_attachment, decrypt_attachment

class CloudCryptoTests(unittest.TestCase):
    def test_roundtrip_and_associated_data(self):
        key=os.urandom(32)
        for size in (0,1,1048520,1048521,2100000):
            plain=os.urandom(size);encrypted=io.BytesIO()
            encrypt_attachment(io.BytesIO(plain),encrypted,key,'file-id')
            output=io.BytesIO();decrypt_attachment(io.BytesIO(encrypted.getvalue()),output,key,'file-id')
            self.assertEqual(output.getvalue(),plain)
            with self.assertRaises(InvalidTag):
                decrypt_attachment(io.BytesIO(encrypted.getvalue()),io.BytesIO(),key,'other-id')
    def test_reject_truncation(self):
        encrypted=io.BytesIO();key=os.urandom(32)
        encrypt_attachment(io.BytesIO(b'test'),encrypted,key,'file')
        with self.assertRaises((InvalidTag,ValueError)):
            decrypt_attachment(io.BytesIO(encrypted.getvalue()[:-1]),io.BytesIO(),key,'file')
