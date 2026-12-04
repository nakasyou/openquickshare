import unittest
from openquickshare.cloud_rpc import CloudClient

class CloudRpcTests(unittest.TestCase):
    def test_find_sharing_encodes_id_and_authorization(self):
        calls=[]
        class Channel:
            def unary_unary(self,path,request_serializer,response_deserializer):
                def call(request,timeout,metadata):
                    calls.append((path,request_serializer(request),metadata))
                    return response_deserializer(b'')
                return call
        client=CloudClient('token',channel=Channel())
        self.assertEqual(client.find_sharing('abc'),b'')
        self.assertEqual(calls[0][0],'/location.nearby.sharing.v1.NearbySharingService/FindSharing')
        self.assertEqual(calls[0][1],b'\x0a\x03abc')
        self.assertEqual(calls[0][2],(('authorization','Bearer token'),))
        client.find_sharing('abc','receiver')
        self.assertEqual(calls[1][1],b'\x0a\x03abc\x12\x08receiver')
