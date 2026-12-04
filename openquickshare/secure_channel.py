"""Authenticated encryption for the UKEY2 v1 device-to-device channel."""
from __future__ import annotations
import hashlib
import hmac
import os
from cryptography.hazmat.primitives import padding
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from .key_derivation import hkdf_sha256
from .protocol import message_type

PURPOSE_SALT=bytes.fromhex('82aa55a0d397f88346ca1cee8d3909b95f13fa7deb1d4ab38376b8256da85510')
MESSAGE_SALT=bytes.fromhex('bf9d2a53c63616d75db0a7165b91c1ef73e537f2427405fa23610a4be657642e')


def directional_keys(shared_secret: bytes, client_init: bytes, server_init: bytes):
    secret=hashlib.sha256(shared_secret).digest()
    next_key=hkdf_sha256(secret,b'UKEY2 v1 next',client_init+server_init,32)
    return tuple(hkdf_sha256(next_key,PURPOSE_SALT,role,32) for role in (b'client',b'server'))


def message_keys(master: bytes):
    return (hkdf_sha256(master,MESSAGE_SALT,b'ENC:2',32),
            hkdf_sha256(master,MESSAGE_SALT,b'SIG:1',32))


def decrypt(pool, master: bytes, encoded: bytes) -> bytes:
    cls=message_type(pool,'securemessage.SecureMessage')
    message=cls.FromString(encoded)
    enc_key, sig_key=message_keys(master)
    expected=hmac.new(sig_key,message.header_and_body,hashlib.sha256).digest()
    if not hmac.compare_digest(expected,message.signature): raise ValueError('invalid message authentication code')
    inner=message_type(pool,'securemessage.HeaderAndBody').FromString(message.header_and_body)
    if inner.header.signature_scheme != 1 or inner.header.encryption_scheme != 2 or len(inner.header.iv)!=16:
        raise ValueError('unsupported secure message header')
    if inner.header.public_metadata != b'\x08\x0d\x10\x01':
        raise ValueError('unexpected secure message metadata')
    d=Cipher(algorithms.AES(enc_key),modes.CBC(inner.header.iv)).decryptor()
    padded=d.update(inner.body)+d.finalize()
    unpad=padding.PKCS7(128).unpadder()
    return unpad.update(padded)+unpad.finalize()


def encrypt(pool, master: bytes, plaintext: bytes) -> bytes:
    enc_key, sig_key=message_keys(master)
    iv=os.urandom(16)
    pad=padding.PKCS7(128).padder()
    padded=pad.update(plaintext)+pad.finalize()
    cipher=Cipher(algorithms.AES(enc_key),modes.CBC(iv)).encryptor()
    inner=message_type(pool,'securemessage.HeaderAndBody')()
    inner.header.signature_scheme=1
    inner.header.encryption_scheme=2
    inner.header.iv=iv
    inner.header.public_metadata=b'\x08\x0d\x10\x01'
    inner.body=cipher.update(padded)+cipher.finalize()
    encoded=inner.SerializeToString()
    msg=message_type(pool,'securemessage.SecureMessage')()
    msg.header_and_body=encoded
    msg.signature=hmac.new(sig_key,encoded,hashlib.sha256).digest()
    return msg.SerializeToString()
