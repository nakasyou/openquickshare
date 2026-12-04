import unittest
from openquickshare.pin import confirmation_pin

class PinTests(unittest.TestCase):
    def test_values_and_length(self):
        self.assertEqual(confirmation_pin(bytes(32)), '0000')
        self.assertEqual(confirmation_pin(b'\x01'+bytes(31)), '0001')
        self.assertEqual(confirmation_pin(b'\xff'+bytes(31)), '0001')
        with self.assertRaises(ValueError): confirmation_pin(b'')
