import unittest
from openquickshare.discovery import endpoint_info

class EndpointInfoTests(unittest.TestCase):
    def test_fast_advertisement(self):
        info=b'\x32'+bytes(range(16))
        data=b'\x4a\x17\x23ABCD'+bytes([len(info)])+info+b'\x33\x1e'
        self.assertEqual(endpoint_info(data),info)
        self.assertEqual(endpoint_info(data[:12]),b'')

    def test_regular_advertisement(self):
        info=b'\x22'+bytes(16)+b'\x02PC'
        payload=b'\x23\xfc\x9f\x5eABCD'+bytes([len(info)])+info+bytes(8)
        data=b'\x48\xfc\x9f\x5e'+len(payload).to_bytes(4,'big')+payload+b'\x12\x34'
        self.assertEqual(endpoint_info(data),info)
