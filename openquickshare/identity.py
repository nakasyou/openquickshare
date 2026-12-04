"""Nearby identity RPCs derived from descriptors embedded in the Windows EXE."""
from __future__ import annotations
from pathlib import Path
import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory, timestamp_pb2

HOST = 'nearby.googleapis.com:443'
SERVICE = 'google.nearby.identity.v1.NearbyService'
DESCRIPTORS = Path(__file__).resolve().parent / 'data'


def build_pool(directory: Path = DESCRIPTORS) -> descriptor_pool.DescriptorPool:
    pool = descriptor_pool.DescriptorPool()
    pool.AddSerializedFile(timestamp_pb2.DESCRIPTOR.serialized_pb)
    loaded = {'google/protobuf/timestamp.proto'}
    for basename in ('resources', 'rpcs', 'binding'):
        proto = descriptor_pb2.FileDescriptorProto.FromString((directory / f'{basename}.descriptor.pb').read_bytes())
        # Annotation imports affect metadata, not the wire format. Retain dependencies
        # needed for actual field types and drop unavailable custom-option definitions.
        deps = [d for d in proto.dependency if d in loaded]
        del proto.dependency[:]
        proto.dependency.extend(deps)
        del proto.public_dependency[:]
        del proto.weak_dependency[:]
        pool.Add(proto)
        loaded.add(proto.name)
    return pool


class IdentityClient:
    def __init__(self, token: str, *, host: str = HOST, channel=None, pool=None):
        if not token:
            raise ValueError('access token is required')
        self._token = token
        self._channel = channel or grpc.secure_channel(host, grpc.ssl_channel_credentials())
        self._owns_channel = channel is None
        self._pool = pool or build_pool()

    def close(self):
        if self._owns_channel:
            self._channel.close()

    def call(self, method: str, request_name: str, response_name: str, **fields):
        prefix = 'google.nearby.identity.v1.'
        request_type = message_factory.GetMessageClass(self._pool.FindMessageTypeByName(prefix + request_name))
        response_type = message_factory.GetMessageClass(self._pool.FindMessageTypeByName(prefix + response_name))
        request = request_type(**fields)
        rpc = self._channel.unary_unary('/' + SERVICE + '/' + method,
                                        request_serializer=lambda m: m.SerializeToString(),
                                        response_deserializer=response_type.FromString)
        return rpc(request, timeout=20, metadata=(('authorization', 'Bearer ' + self._token),))

    def account_info(self):
        return self.call('GetAccountInfo', 'GetAccountInfoRequest', 'GetAccountInfoResponse')

    def publish_device(self, device):
        return self.call('PublishDevice', 'PublishDeviceRequest', 'PublishDeviceResponse', device=device)

    def query_shared_credentials(self, name: str, page_size: int = 100):
        page_token = ''
        while True:
            result = self.call('QuerySharedCredentials', 'QuerySharedCredentialsRequest',
                               'QuerySharedCredentialsResponse', name=name,
                               page_size=page_size, page_token=page_token)
            yield from result.shared_credentials
            if not result.next_page_token:
                return
            if result.next_page_token == page_token:
                raise RuntimeError('server returned a repeated page token')
            page_token = result.next_page_token
