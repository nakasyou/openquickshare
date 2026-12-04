import unittest
from openquickshare.protocol import build_pool, message_type, parse_message

class ProtocolTests(unittest.TestCase):
    def test_connection_frame_round_trip(self):
        pool = build_pool()
        name = 'location.nearby.connections.OfflineFrame'
        frame = message_type(pool, name)()
        frame.v1.connection_request.endpoint_id = 'ABCD'
        frame.v1.connection_request.endpoint_info = b'test'
        parsed = parse_message(pool, name, frame.SerializeToString())
        self.assertEqual(parsed.v1.connection_request.endpoint_id, 'ABCD')
        self.assertEqual(parsed.v1.connection_request.endpoint_info, b'test')

    def test_sharing_frame_round_trip(self):
        pool = build_pool()
        name = 'nearby.sharing.service.proto.Frame'
        frame = message_type(pool, name)()
        entry = frame.v1.introduction.file_metadata.add()
        entry.name, entry.size, entry.payload_id = 'example.txt', 3, 42
        parsed = parse_message(pool, name, frame.SerializeToString())
        self.assertEqual(parsed.v1.introduction.file_metadata[0].payload_id, 42)
        self.assertEqual(parsed.v1.introduction.file_metadata[0].name, 'example.txt')

if __name__ == '__main__': unittest.main()
