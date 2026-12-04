import struct
import unittest
from unittest.mock import patch

from openquickshare.ble_receive import build_advertisement
from openquickshare.ble_transport import SERVICE_HASH


class BleAdvertisementTests(unittest.TestCase):
    def test_regular_advertisement_contains_reserved_address_and_fields(self):
        with patch('openquickshare.private_identity.local_endpoint_info', return_value=b'\x22'+bytes(16)+b'\x0eOpenQuickShare'):
            advertisement = build_advertisement('OpenQuickShare', 'ABCD')
        self.assertEqual(advertisement[:4], b'\x48' + SERVICE_HASH)
        size = struct.unpack('>I', advertisement[4:8])[0]
        payload = advertisement[8:8 + size]
        self.assertEqual(payload[:8], b'\x23' + SERVICE_HASH + b'ABCD')
        self.assertEqual(payload[8], 32)
        self.assertEqual(payload[-8:], bytes(8))
        self.assertEqual(len(advertisement), 8 + size + 2)

    def test_invalid_name_and_endpoint_are_rejected(self):
        with self.assertRaises(ValueError):
            build_advertisement('', 'ABCD')
        with self.assertRaises(ValueError):
            build_advertisement('device', 'ABC')
