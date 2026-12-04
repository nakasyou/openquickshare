import unittest
from openquickshare.identity import IdentityClient, build_pool

class FakeChannel:
    def __init__(self):
        self.calls = []
    def unary_unary(self, method, request_serializer, response_deserializer):
        def call(request, timeout, metadata):
            self.calls.append((method, request_serializer(request), timeout, metadata))
            return response_deserializer(b'')
        return call

class IdentityTests(unittest.TestCase):
    def test_account_info_call(self):
        channel = FakeChannel()
        client = IdentityClient('test-token', channel=channel, pool=build_pool())
        result = client.account_info()
        self.assertEqual(result.DESCRIPTOR.full_name, 'google.nearby.identity.v1.GetAccountInfoResponse')
        self.assertEqual(channel.calls[0][0], '/google.nearby.identity.v1.NearbyService/GetAccountInfo')
        self.assertEqual(channel.calls[0][1], b'')
        self.assertEqual(channel.calls[0][3], (('authorization', 'Bearer test-token'),))

if __name__ == '__main__': unittest.main()
