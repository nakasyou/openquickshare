"""Ephemeral identity for Android's nearby QR handshake.

The QR payload is a version 0 marker followed by a compressed P-256 public
key. The private key must live as long as the matching send session.
"""
from __future__ import annotations

from dataclasses import dataclass
import hashlib
import hmac
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat
from .cloud_transfer import link_for_key
from .key_derivation import hkdf_sha256


@dataclass(frozen=True)
class QrIdentity:
    private_key: ec.EllipticCurvePrivateKey

    @classmethod
    def generate(cls) -> 'QrIdentity':
        return cls(ec.generate_private_key(ec.SECP256R1()))

    @property
    def payload(self) -> bytes:
        return b'\0\0' + self.private_key.public_key().public_bytes(
            Encoding.X962, PublicFormat.CompressedPoint)

    @property
    def link(self) -> str:
        return link_for_key(self.payload)

    def sign_handshake(self, authentication_token: bytes) -> bytes:
        if not authentication_token:
            raise ValueError('authentication token is required')
        der=self.private_key.sign(authentication_token, ec.ECDSA(hashes.SHA256()))
        r,s=decode_dss_signature(der)
        return r.to_bytes(32,'big')+s.to_bytes(32,'big')

    def verify_receiver(self, authentication_token: bytes, received_mac: bytes) -> bool:
        if not authentication_token or len(received_mac)!=16:
            return False
        key=hkdf_sha256(self.payload,b'',b'authKey',16)
        expected=hmac.new(key,authentication_token,hashlib.sha256).digest()[:16]
        return hmac.compare_digest(expected,received_mac)

    def matches_advertisement(self, endpoint_info: bytes) -> bool:
        """Match the QR token in a complete Nearby Sharing endpoint info."""
        if len(endpoint_info)<17 or endpoint_info[0]>>5 not in (0,1):
            return False
        offset=17
        if not endpoint_info[0]&0x10:
            if offset>=len(endpoint_info):return False
            length=endpoint_info[offset];offset+=1
            if not 1<=length<=32 or offset+length>len(endpoint_info):return False
            offset+=length
        token=None
        while offset<len(endpoint_info):
            if offset+2>len(endpoint_info):return False
            kind,length=endpoint_info[offset:offset+2];offset+=2
            if offset+length>len(endpoint_info):return False
            value=endpoint_info[offset:offset+length];offset+=length
            if kind==1:
                if token is not None:return False
                token=value
        if token is None:return False
        context=hkdf_sha256(self.payload,b'',b'advertisingContext',16)
        if hmac.compare_digest(token,context):return True
        if len(token)<28:return False
        key=hkdf_sha256(self.payload,b'',b'encryptionKey',16)
        try:
            AESGCM(key).decrypt(token[:12],token[12:],context)
            return True
        except (InvalidTag,ValueError):
            return False
