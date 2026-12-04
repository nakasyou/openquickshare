"""Message construction from protobuf descriptors extracted from the Windows EXE.

This module does not implement transport or encryption. A protobuf message alone
is not a valid Quick Share connection.
"""
from pathlib import Path
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory, timestamp_pb2

DESCRIPTORS = Path(__file__).resolve().parent / 'data'


def build_pool(directory: Path = DESCRIPTORS):
    pool = descriptor_pool.DescriptorPool()
    pool.AddSerializedFile(timestamp_pb2.DESCRIPTOR.serialized_pb)
    loaded = {'google/protobuf/timestamp.proto'}
    for basename in ('sharing_enums', 'offline_wire_formats', 'wire_format', 'securemessage', 'ukey', 'device_to_device_messages', 'securegcm', 'ble_frames'):
        proto = descriptor_pb2.FileDescriptorProto.FromString((directory / f'{basename}.descriptor.pb').read_bytes())
        dependencies = [name for name in proto.dependency if name in loaded]
        del proto.dependency[:]
        proto.dependency.extend(dependencies)
        del proto.public_dependency[:]
        del proto.weak_dependency[:]
        pool.Add(proto)
        loaded.add(proto.name)
    return pool


def message_type(pool, qualified_name):
    return message_factory.GetMessageClass(pool.FindMessageTypeByName(qualified_name))


def parse_message(pool, qualified_name, data):
    message = message_type(pool, qualified_name)()
    message.ParseFromString(data)
    return message
