import unittest
from openquickshare.discovery import is_quickshare_advertisement

class DiscoveryTests(unittest.TestCase):
    def test_observed_marker(self):
        self.assertTrue(is_quickshare_advertisement(bytes.fromhex('48fc9f5e0000')))
        self.assertFalse(is_quickshare_advertisement(bytes.fromhex('48fc9f')))
        self.assertFalse(is_quickshare_advertisement(bytes.fromhex('48fc9f5f0000')))
