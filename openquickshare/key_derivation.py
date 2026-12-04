"""UKEY2 key-derivation primitives reconstructed from the Windows executable.

The result must not be used for a transfer until interoperability with a peer
has been verified. This module does not implement the UKEY2 handshake.
"""
import hashlib
import hmac

AUTH_LABEL = b'UKEY2 v1 auth'
NEXT_LABEL = b'UKEY2 v1 next'


def hkdf_sha256(ikm: bytes, salt: bytes, info: bytes, length: int) -> bytes:
    if not 0 <= length <= 255 * hashlib.sha256().digest_size:
        raise ValueError('invalid HKDF length')
    prk = hmac.new(salt or bytes(hashlib.sha256().digest_size), ikm, hashlib.sha256).digest()
    result = bytearray()
    previous = b''
    for counter in range(1, (length + 31) // 32 + 1):
        previous = hmac.new(prk, previous + info + bytes([counter]), hashlib.sha256).digest()
        result.extend(previous)
    return bytes(result[:length])


def derive_auth_secret(shared_secret: bytes, client_init: bytes, server_init: bytes, length: int = 32) -> bytes:
    if not shared_secret or not client_init or not server_init:
        raise ValueError('the shared secret and both handshake messages are required')
    return hkdf_sha256(shared_secret, AUTH_LABEL, client_init + server_init, length)
