import copy
import hashlib
import hmac
import os
import time
import unittest
from unittest.mock import patch

from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from openquickshare.certificates import public_certificate_type
from openquickshare.key_derivation import hkdf_sha256
from openquickshare.private_identity import (
    create_identity, decrypt_metadata, active_private_certificates,
    encrypted_metadata_key, find_advertised_certificate, peer_knows_local_secret,
    paired_message, verified_self_peer, metadata_type,
    register_identity,
)
from openquickshare.protocol import build_pool, message_type


def template():
    secret=os.urandom(32); metadata_key=os.urandom(14)
    metadata=metadata_type()(field_1=b'Phone',field_6=b'owner@example.test')
    cert=public_certificate_type()(secret_id=hashlib.sha256(secret).digest(),authenticity_key=secret,
        public_key=b'placeholder',metadata_key=metadata_key,for_self_share=True,
        metadata_key_tag=hmac.new(bytes(32),metadata_key,hashlib.sha256).digest(),
        encrypted_metadata=AESGCM(hkdf_sha256(metadata_key,b'',b'',32)).encrypt(
            hkdf_sha256(secret,b'',b'',12),metadata.SerializeToString(),None))
    cert.start_time.seconds=int(time.time())-60;cert.end_time.seconds=int(time.time())+60
    return cert


class PrivateIdentityTests(unittest.TestCase):
    def setUp(self):
        with patch('openquickshare.private_identity.load_certificates',return_value=[template()]):
            self.identity=create_identity('client')
        self.cert,self.key=active_private_certificates(self.identity)[0]
        self.secret=os.urandom(32)
        self.paired=message_type(build_pool(),'nearby.sharing.service.proto.PairedKeyEncryptionFrame')()

    def test_metadata_and_advertisement(self):
        self.assertEqual(decrypt_metadata(self.cert).field_1,b'OpenQuickShare')
        advertised=b'\x32'+encrypted_metadata_key(self.cert,b'\x12\x34')
        self.assertEqual(find_advertised_certificate([self.cert],advertised),self.cert)
        self.assertIsNone(find_advertised_certificate([self.cert],advertised[:-1]+bytes([advertised[-1]^1])))

    def test_self_share_requires_both_signature_and_secret_proof(self):
        endpoint=b'\x32'+encrypted_metadata_key(self.cert)
        with patch('openquickshare.private_identity.identity_context',return_value=(self.identity,[self.cert])):
            paired_message(self.paired,self.secret,1,endpoint)
            self.assertTrue(peer_knows_local_secret(self.identity,self.secret,self.paired.secret_id_hash))
            self.assertTrue(verified_self_peer(self.paired,self.secret,1))
            self.assertFalse(verified_self_peer(self.paired,self.secret,2))
            bad=type(self.paired)();bad.CopyFrom(self.paired);bad.secret_id_hash=bytes(6)
            self.assertFalse(verified_self_peer(bad,self.secret,1))
            bad.CopyFrom(self.paired);bad.signed_data=b'bad'
            self.assertFalse(verified_self_peer(bad,self.secret,1))
            other=copy.deepcopy(self.cert);other.for_self_share=False
            with patch('openquickshare.private_identity.identity_context',return_value=(self.identity,[other])):
                self.assertFalse(verified_self_peer(self.paired,self.secret,1))

    def test_corrupt_metadata_tag_is_rejected(self):
        self.cert.metadata_key_tag=bytes(32)
        with self.assertRaises(ValueError): decrypt_metadata(self.cert)

    def test_failed_publish_retains_pending_keys_for_retry(self):
        store={}
        def get(service,key): return store.get(key)
        def put(service,key,value): store[key]=value
        def delete(service,key): del store[key]
        with patch('openquickshare.private_identity.keyring.get_password',side_effect=get), \
             patch('openquickshare.private_identity.keyring.set_password',side_effect=put), \
             patch('openquickshare.private_identity.keyring.delete_password',side_effect=delete), \
             patch('openquickshare.private_identity.create_identity',return_value=self.identity), \
             patch('openquickshare.private_identity.publish_identity',side_effect=[RuntimeError('offline'),None]) as publish:
            with self.assertRaises(RuntimeError): register_identity(object(),'client')
            self.assertIn('client:pending',store)
            result=register_identity(object(),'client')
            self.assertEqual(result['device_id'],self.identity['device_id'])
            self.assertIn('client',store)
            self.assertNotIn('client:pending',store)
            self.assertEqual(publish.call_count,2)
