"""Local self-share credentials and Identity API registration.

Wire details are recovered from the Windows binary and its Identity responses.
Private keys are stored in the desktop keyring, never in the project directory.
"""
from __future__ import annotations
import base64
import hashlib
import hmac
import json
import os
import secrets
import time
import uuid

import keyring
from google.protobuf import descriptor_pb2, descriptor_pool, message_factory
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from .certificates import load_certificates, public_certificate_type
from .key_derivation import hkdf_sha256

SERVICE = 'openquickshare.google.private_identity'


def metadata_type():
    file = descriptor_pb2.FileDescriptorProto(name='identity_metadata_partial.proto', package='openquickshare.identity')
    message = file.message_type.add(name='Metadata')
    for number in (1, 2, 3, 4, 5, 6, 7, 9):
        message.field.add(name=f'field_{number}', number=number, label=1, type=12)
    message.field.add(name='field_8', number=8, label=1, type=8)
    pool = descriptor_pool.DescriptorPool(); pool.Add(file)
    return message_factory.GetMessageClass(pool.FindMessageTypeByName('openquickshare.identity.Metadata'))


def decrypt_metadata(cert):
    if len(cert.authenticity_key) != 32 or len(cert.metadata_key) != 14 or len(cert.metadata_key_tag) != 32:
        raise ValueError('invalid certificate metadata parameters')
    expected = hmac.new(bytes(32), cert.metadata_key, hashlib.sha256).digest()
    if not hmac.compare_digest(expected, cert.metadata_key_tag):
        raise ValueError('invalid metadata key tag')
    key = hkdf_sha256(cert.metadata_key, b'', b'', 32)
    nonce = hkdf_sha256(cert.authenticity_key, b'', b'', 12)
    plaintext = AESGCM(key).decrypt(nonce, cert.encrypted_metadata, None)
    return metadata_type().FromString(plaintext)


def _b64(value): return base64.b64encode(value).decode('ascii')
def _unb64(value): return base64.b64decode(value, validate=True)


def create_identity(client_id, name='OpenQuickShare'):
    name_bytes = name.encode('utf-8')
    if not 1 <= len(name_bytes) <= 32: raise ValueError('name must be 1–32 UTF-8 bytes')
    templates = []
    for cert in load_certificates(client_id):
        if cert.for_self_share:
            try:
                metadata = decrypt_metadata(cert)
                if metadata.field_6: templates.append(metadata)
            except (ValueError, TypeError, InvalidTag):
                continue
    accounts = {m.field_6 for m in templates}
    if len(accounts) != 1: raise ValueError('need an unambiguous self-share account certificate; synchronize certificates first')
    metadata = metadata_type().FromString(templates[0].SerializeToString())
    metadata.field_1 = name_bytes
    metadata.ClearField('field_4')  # Do not publish another device's Bluetooth address.
    raw_metadata = metadata.SerializeToString()
    now = int(time.time()); certificates = []
    Cert = public_certificate_type()
    for index in range(3):
        secret = os.urandom(32); metadata_key = os.urandom(14)
        key = ec.generate_private_key(ec.SECP256R1())
        public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        private = key.private_bytes(serialization.Encoding.DER, serialization.PrivateFormat.PKCS8, serialization.NoEncryption())
        cert = Cert(secret_id=hashlib.sha256(secret).digest(), authenticity_key=secret,
                    public_key=public, metadata_key=metadata_key,
                    encrypted_metadata=AESGCM(hkdf_sha256(metadata_key,b'',b'',32)).encrypt(
                        hkdf_sha256(secret,b'',b'',12), raw_metadata, None),
                    metadata_key_tag=hmac.new(bytes(32),metadata_key,hashlib.sha256).digest(), for_self_share=True)
        cert.start_time.seconds = now - 300 + index * 172800
        cert.end_time.seconds = now - 300 + (index + 1) * 172800
        certificates.append({'certificate': _b64(cert.SerializeToString()), 'private_key': _b64(private),
                             'id': secrets.randbits(63)})
    return {'version': 1, 'device_id': uuid.uuid4().hex, 'name': name, 'certificates': certificates}


def load_identity(client_id):
    raw = keyring.get_password(SERVICE,client_id)
    return json.loads(raw) if raw else None


def save_identity(client_id, identity):
    keyring.set_password(SERVICE,client_id,json.dumps(identity,separators=(',',':')))


def publish_identity(client, identity):
    pool = client._pool
    Device = message_factory.GetMessageClass(pool.FindMessageTypeByName('google.nearby.identity.v1.Device'))
    device = Device(name='devices/'+identity['device_id'], display_name=identity['name'], contact=1)
    group = device.per_visibility_shared_credentials.add(visibility=1)
    for item in identity['certificates']:
        cert = public_certificate_type().FromString(_unb64(item['certificate']))
        credential = group.shared_credentials.add(id=item['id'],data_type=1,data=cert.SerializeToString())
        credential.expiration_time.seconds=cert.end_time.seconds
        credential.expiration_time.nanos=cert.end_time.nanos
    return client.publish_device(device)


def active_private_certificates(identity):
    now = time.time(); result=[]
    if not identity: return result
    cls=public_certificate_type()
    for record in identity['certificates'] + identity.get('previous_certificates', []):
        cert=cls.FromString(_unb64(record['certificate']))
        if cert.start_time.ToSeconds() <= now < cert.end_time.ToSeconds():
            key=serialization.load_der_private_key(_unb64(record['private_key']),password=None)
            result.append((cert,key))
    return result


def register_identity(client, client_id):
    """Publish pending credentials safely and rotate before the last expiry."""
    pending_key = client_id + ':pending'
    old = load_identity(client_id)
    raw_pending = keyring.get_password(SERVICE, pending_key)
    pending = json.loads(raw_pending) if raw_pending else None
    now = time.time()
    if pending is None:
        if old:
            certs = [public_certificate_type().FromString(_unb64(c['certificate'])) for c in old['certificates']]
            if active_private_certificates(old) and max(c.end_time.ToSeconds() for c in certs) > now + 172800:
                publish_identity(client, old)
                return old
        pending = create_identity(client_id, old['name'] if old else 'OpenQuickShare')
        if old:
            pending['device_id'] = old['device_id']
            pending['previous_certificates'] = [record for record in old['certificates'] + old.get('previous_certificates', [])
                if public_certificate_type().FromString(_unb64(record['certificate'])).end_time.ToSeconds() > now]
        keyring.set_password(SERVICE, pending_key, json.dumps(pending,separators=(',',':')))
    publish_identity(client, pending)
    save_identity(client_id, pending)
    keyring.delete_password(SERVICE, pending_key)
    return pending


def refresh_identity_if_needed():
    """Refresh an already registered device before its credentials expire."""
    from .windows_credentials import read_client
    from .credentials import load_refresh_token, refresh_access_token
    from .identity import IdentityClient
    try:
        client_id,client_secret=read_client()
    except (OSError,ValueError):
        return
    identity=load_identity(client_id)
    if not identity: return
    now=time.time()
    certs=[public_certificate_type().FromString(_unb64(c['certificate'])) for c in identity['certificates']]
    if active_private_certificates(identity) and max(c.end_time.ToSeconds() for c in certs)>now+172800:
        return
    refresh=load_refresh_token(client_id)
    if not refresh: raise ValueError('Google sign-in required to renew self-share credentials')
    token=refresh_access_token(client_id,client_secret,refresh)
    client=IdentityClient(token['access_token'])
    try:
        from .certificates import sync_certificates
        sync_certificates(client,client_id)
        register_identity(client,client_id)
    finally:
        client.close()


def encrypted_metadata_key(cert, salt=None):
    salt=os.urandom(2) if salt is None else salt
    if len(salt)!=2: raise ValueError('salt must be two bytes')
    ctr=Cipher(algorithms.AES(cert.authenticity_key),modes.CTR(hkdf_sha256(salt,b'',b'',16))).encryptor()
    return salt+ctr.update(cert.metadata_key)+ctr.finalize()


def find_advertised_certificate(certs, endpoint_info):
    if len(endpoint_info)<17: return None
    advertised=endpoint_info[1:17]
    for cert in certs:
        if len(cert.authenticity_key)!=32 or len(cert.metadata_key)!=14: continue
        if hmac.compare_digest(encrypted_metadata_key(cert,advertised[:2]),advertised): return cert
    return None


def peer_knows_local_secret(identity, auth_secret, value):
    return len(value)==6 and any(hmac.compare_digest(hkdf_sha256(auth_secret,cert.authenticity_key,b'',6),value)
                                for cert,_ in active_private_certificates(identity))


def identity_context():
    """Load local credentials; fail closed when the keyring is unavailable."""
    from .windows_credentials import read_client
    try:
        client_id,_=read_client()
        return load_identity(client_id),load_certificates(client_id)
    except (OSError, ValueError, keyring.errors.KeyringError):
        return None,[]


def local_endpoint_info(name='OpenQuickShare'):
    identity,_=identity_context()
    private=active_private_certificates(identity)
    if private:
        encoded=name.encode('utf-8')
        return b'\x22'+encrypted_metadata_key(private[0][0])+bytes([len(encoded)])+encoded
    encoded=name.encode('utf-8')
    return b'\x22'+os.urandom(16)+bytes([len(encoded)])+encoded


def paired_message(paired, auth_secret, role, endpoint_info):
    identity,certs=identity_context()
    private=active_private_certificates(identity)
    remote=find_advertised_certificate(certs,endpoint_info or b'')
    if private:
        paired.signed_data=private[0][1].sign(bytes([role])+auth_secret,ec.ECDSA(hashes.SHA256()))
    else:
        paired.signed_data=os.urandom(72)
    if remote:
        paired.secret_id_hash=hkdf_sha256(auth_secret,remote.authenticity_key,b'',6)
    else:
        paired.secret_id_hash=os.urandom(6)


def verified_self_peer(paired, auth_secret, role):
    """Require local secret possession and a valid signature from a self credential."""
    from .certificates import verify_peer_signature
    identity, certs=identity_context()
    if not peer_knows_local_secret(identity,auth_secret,paired.secret_id_hash): return False
    local=active_private_certificates(identity)
    if not local: return False
    try:
        account=decrypt_metadata(local[0][0]).field_6
        for cert in certs:
            if not cert.for_self_share: continue
            if decrypt_metadata(cert).field_6 != account: continue
            if verify_peer_signature([cert],paired,auth_secret,role): return True
    except (ValueError,TypeError,InvalidTag):
        return False
    return False
