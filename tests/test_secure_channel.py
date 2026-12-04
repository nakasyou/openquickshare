import unittest
from openquickshare.protocol import build_pool
from openquickshare.secure_channel import encrypt, decrypt

class SecureChannelTests(unittest.TestCase):
    def test_round_trip_and_reject_tampering(self):
        pool=build_pool(); key=bytes(range(32))
        encoded=encrypt(pool,key,b'hello')
        self.assertEqual(decrypt(pool,key,encoded),b'hello')
        damaged=bytearray(encoded); damaged[-1] ^= 1
        with self.assertRaises(ValueError): decrypt(pool,key,bytes(damaged))
