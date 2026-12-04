"""Experimental access to Nearby Sharing's cloud RPC service.

Request layouts here were recovered from the connected Pixel's Play Services.
"""
from __future__ import annotations

import grpc
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory

HOST = 'nearbysharing-pa.googleapis.com:443'
SERVICE = 'location.nearby.sharing.v1.NearbySharingService'


def find_sharing_request_type():
    schema=descriptor_pb2.FileDescriptorProto(name='cloud_sharing_partial.proto', package='openquickshare.cloud')
    message=schema.message_type.add(name='FindSharingRequest')
    message.field.add(name='sharing_id',number=1,label=1,type=9)
    message.field.add(name='receiver_id',number=2,label=1,type=9)
    pool=descriptor_pool.DescriptorPool();pool.Add(schema)
    return message_factory.GetMessageClass(pool.FindMessageTypeByName('openquickshare.cloud.FindSharingRequest'))


class CloudClient:
    def __init__(self, token: str, *, channel=None):
        if not token: raise ValueError('access token is required')
        self._token=token
        self._channel=channel or grpc.secure_channel(HOST,grpc.ssl_channel_credentials())
        self._owns_channel=channel is None

    def find_sharing(self, sharing_id: str, receiver_id: str = '') -> bytes:
        if not sharing_id: raise ValueError('sharing ID is required')
        request=find_sharing_request_type()(sharing_id=sharing_id)
        if receiver_id: request.receiver_id=receiver_id
        rpc=self._channel.unary_unary('/'+SERVICE+'/FindSharing',
            request_serializer=lambda message:message.SerializeToString(),response_deserializer=bytes)
        return rpc(request,timeout=20,metadata=(('authorization','Bearer '+self._token),))

    def call_raw(self, method: str, payload: bytes, sharing_id: str = '') -> bytes:
        allowed={'CreateSharing','CancelSharing','UpdateSharing','UpdateSharingUploads','RegisterReceiver','RemoveReceiver'}
        if method not in allowed: raise ValueError('unsupported cloud method')
        metadata=[('authorization','Bearer '+self._token)]
        if sharing_id: metadata.append(('cloud-sharing-id',sharing_id))
        return self._channel.unary_unary('/'+SERVICE+'/'+method)(payload,timeout=20,metadata=metadata)

    def close(self):
        if self._owns_channel:self._channel.close()
