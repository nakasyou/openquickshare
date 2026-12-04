import unittest
import time
from types import SimpleNamespace
from unittest.mock import patch
from openquickshare.certificates import sync_certificates, load_certificates, verify_peer_signature, public_certificate_type
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec


class CertificateTests(unittest.TestCase):
    def test_sync_and_load(self):
        cls = public_certificate_type()
        cert = cls(secret_id=b'id', public_key=b'key')
        cert.start_time.seconds = int(time.time()) - 10
        cert.end_time.seconds = int(time.time()) + 100
        data = cert.SerializeToString()
        client = SimpleNamespace(query_shared_credentials=lambda name: [SimpleNamespace(data_type=1, id=1, data=data, expiration_time=SimpleNamespace(seconds=int(time.time())+100), HasField=lambda name: True)])
        with patch('openquickshare.certificates.keyring.set_password') as save:
            self.assertEqual(sync_certificates(client, 'client'), 1)
            blob = save.call_args.args[2]
        with patch('openquickshare.certificates.keyring.get_password', return_value=blob):
            self.assertEqual(load_certificates('client')[0].secret_id, b'id')

    def test_failed_sync_preserves_cache(self):
        client = SimpleNamespace(query_shared_credentials=lambda name: [SimpleNamespace(data_type=1, id=1, data=b'')])
        with patch('openquickshare.certificates.keyring.set_password') as save:
            with self.assertRaises(ValueError): sync_certificates(client, 'client')
            save.assert_not_called()

    def test_peer_signature_is_bound_to_role_and_auth_secret(self):
        key = ec.generate_private_key(ec.SECP256R1())
        public = key.public_key().public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
        cert = SimpleNamespace(public_key=public)
        secret = bytes(range(32))
        signature = key.sign(b'\x02' + secret, ec.ECDSA(hashes.SHA256()))
        paired = SimpleNamespace(signed_data=signature, optional_signed_data=b'')
        self.assertTrue(verify_peer_signature([cert], paired, secret, 2))
        self.assertFalse(verify_peer_signature([cert], paired, secret, 1))
        self.assertFalse(verify_peer_signature([cert], paired, bytes(32), 2))

    def test_expired_and_unbounded_certificates_are_not_trusted(self):
        cls = public_certificate_type()
        import base64
        import json
        cert = cls(secret_id=b'id', public_key=b'key')
        cert.start_time.seconds = int(time.time()) - 10
        cert.end_time.seconds = int(time.time()) + 100
        data = base64.b64encode(cert.SerializeToString()).decode()
        cert.start_time.seconds = int(time.time()) + 10
        future = base64.b64encode(cert.SerializeToString()).decode()
        with patch('openquickshare.certificates.keyring.get_password', return_value=json.dumps([
            {'data': data, 'expires': 1}, {'data': data}, {'data': future, 'expires': int(time.time()) + 100},
            {'data': data, 'expires': int(time.time()) + 100}
        ])):
            self.assertEqual(len(load_certificates('client')), 1)
