"""Download and cache the account's shared Nearby public certificates."""
from __future__ import annotations
import base64
import json
import time
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key
import keyring
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory, timestamp_pb2

SERVICE='openquickshare.google.certificates'


def public_certificate_type():
    """Fields shared by the Identity RPC certificate, as observed in the EXE.

    This is distinct from the similarly named transfer-frame certificate: its
    validity fields are embedded Timestamp messages, not integer fields.
    Unknown fields are preserved by protobuf.
    """
    pool = descriptor_pool.DescriptorPool()
    pool.AddSerializedFile(timestamp_pb2.DESCRIPTOR.serialized_pb)
    file = descriptor_pb2.FileDescriptorProto(name='identity_certificate_partial.proto', package='openquickshare.identity')
    file.dependency.append('google/protobuf/timestamp.proto')
    message = file.message_type.add(name='PublicCertificate')
    for number, name, kind in ((1, 'secret_id', 12), (2, 'authenticity_key', 12),
                               (3, 'public_key', 12), (4, 'start_time', 11), (5, 'end_time', 11),
                               (7, 'metadata_key', 12), (8, 'encrypted_metadata', 12),
                               (9, 'metadata_key_tag', 12), (10, 'for_self_share', 8)):
        field = message.field.add(name=name, number=number, label=1, type=kind)
        if kind == 11:
            field.type_name = '.google.protobuf.Timestamp'
    pool.Add(file)
    return message_factory.GetMessageClass(pool.FindMessageTypeByName('openquickshare.identity.PublicCertificate'))


def sync_certificates(client, client_id: str) -> int:
    certificate_type=public_certificate_type()
    records=[]
    for item in client.query_shared_credentials('devices/self'):
        if item.data_type!=1:
            continue
        cert=certificate_type.FromString(item.data)
        if not cert.secret_id or not cert.public_key:
            raise ValueError('received an invalid public certificate')
        records.append({'id':item.id,'data':base64.b64encode(item.data).decode('ascii'),
                        'expires':item.expiration_time.seconds if item.HasField('expiration_time') else 0})
    keyring.set_password(SERVICE,client_id,json.dumps(records,separators=(',',':')))
    return len(records)


def load_certificates(client_id: str):
    encoded=keyring.get_password(SERVICE,client_id)
    if encoded is None: return []
    records=json.loads(encoded)
    cls=public_certificate_type()
    now=time.time()
    certificates=[]
    for item in records:
        if item.get('expires',0)<=now:
            continue
        cert=cls.FromString(base64.b64decode(item['data'],validate=True))
        if (cert.HasField('start_time') and cert.HasField('end_time')
                and cert.start_time.ToSeconds() <= now < cert.end_time.ToSeconds()):
            certificates.append(cert)
    return certificates


def verify_peer_signature(certificates, paired, auth_secret: bytes, role: int) -> bool:
    """Verify a peer signature against unexpired certificates obtained from Google."""
    if role not in (1,2) or len(auth_secret)!=32:
        raise ValueError('invalid signature context')
    for certificate in certificates:
        try:
            key=load_der_public_key(certificate.public_key)
            if not isinstance(key,ec.EllipticCurvePublicKey): continue
            for signature in (paired.signed_data,paired.optional_signed_data):
                if not signature: continue
                try:
                    key.verify(signature,bytes([role])+auth_secret,ec.ECDSA(hashes.SHA256()))
                    return True
                except (InvalidSignature,ValueError):
                    continue
        except (TypeError,ValueError):
            continue
    return False


def verify_cached_peer(paired, auth_secret: bytes, role: int) -> bool:
    from .windows_credentials import read_client
    try:
        client_id, _ = read_client()
        certificates = load_certificates(client_id)
    except (OSError, ValueError, keyring.errors.KeyringError):
        return False
    return verify_peer_signature(certificates,paired,auth_secret,role)
