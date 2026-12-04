import unittest
import hashlib
import hmac
import os
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from openquickshare.cloud_transfer import key_from_link
from openquickshare.qr_identity import QrIdentity
from openquickshare.key_derivation import hkdf_sha256


class QrIdentityTests(unittest.TestCase):
    def test_payload_and_signature_use_same_key(self):
        identity=QrIdentity.generate()
        payload=key_from_link(identity.link)
        self.assertEqual(len(payload),35)
        self.assertEqual(payload[:2],b'\0\0')
        public=ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(),payload[2:])
        signature=identity.sign_handshake(b'test token')
        self.assertEqual(len(signature),64)
        der=encode_dss_signature(int.from_bytes(signature[:32],'big'),int.from_bytes(signature[32:],'big'))
        public.verify(der,b'test token',ec.ECDSA(hashes.SHA256()))

    def test_session_keys_are_ephemeral(self):
        self.assertNotEqual(QrIdentity.generate().payload,QrIdentity.generate().payload)

    def test_receiver_authentication_is_bound_to_qr_and_session(self):
        identity=QrIdentity.generate();token=b'connection authentication token'
        mac=hmac.new(hkdf_sha256(identity.payload,b'',b'authKey',16),token,hashlib.sha256).digest()[:16]
        self.assertTrue(identity.verify_receiver(token,mac))
        self.assertFalse(identity.verify_receiver(token+b'changed',mac))
        self.assertFalse(QrIdentity.generate().verify_receiver(token,mac))

    def test_advertisement_matching_plain_and_encrypted_tokens(self):
        identity=QrIdentity.generate()
        context=hkdf_sha256(identity.payload,b'',b'advertisingContext',16)
        key=hkdf_sha256(identity.payload,b'',b'encryptionKey',16)
        nonce=os.urandom(12)
        encrypted=nonce+AESGCM(key).encrypt(nonce,b'Pixel',context)
        header=b'\x30'+bytes(16)
        for token in (context,encrypted):
            advertisement=header+bytes([1,len(token)])+token
            self.assertTrue(identity.matches_advertisement(advertisement))
            self.assertFalse(QrIdentity.generate().matches_advertisement(advertisement))
            self.assertFalse(identity.matches_advertisement(advertisement[:-1]))
            self.assertFalse(identity.matches_advertisement(advertisement+bytes([1,len(token)])+token))
