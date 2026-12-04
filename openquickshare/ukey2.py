"""Experimental UKEY2 initiator, reconstructed from the Windows binary.

No peer interoperability has yet been established. Callers must authenticate
and verify the resulting connection before transferring any data.
"""
from __future__ import annotations
import hashlib
import secrets
from dataclasses import dataclass
from cryptography.hazmat.primitives.asymmetric import ec
from .key_derivation import derive_auth_secret
from .protocol import build_pool, message_type

NEXT_PROTOCOL = 'AES_256_CBC-HMAC_SHA256'
P256_SHA512 = 100


def _integer(value: int) -> bytes:
    raw = value.to_bytes(32, 'big')
    return b'\x00' + raw if raw[0] & 0x80 else raw


@dataclass(frozen=True)
class HandshakeResult:
    client_finished: bytes
    shared_secret: bytes
    auth_secret: bytes


class Initiator:
    def __init__(self):
        self.pool = build_pool()
        self.private_key = ec.generate_private_key(ec.SECP256R1())
        self.client_init = b''
        self._finished = b''
        self._done = False

    def _message(self, name):
        return message_type(self.pool, name)()

    def start(self) -> bytes:
        if self.client_init:
            raise ValueError('handshake already started')
        pub = self.private_key.public_key().public_numbers()
        key = self._message('securemessage.GenericPublicKey')
        key.type = 1
        key.ec_p256_public_key.x = _integer(pub.x)
        key.ec_p256_public_key.y = _integer(pub.y)
        finished = self._message('securegcm.Ukey2ClientFinished')
        finished.public_key = key.SerializeToString()
        envelope = self._message('securegcm.Ukey2Message')
        envelope.message_type = 4
        envelope.message_data = finished.SerializeToString()
        self._finished = envelope.SerializeToString()
        init = self._message('securegcm.Ukey2ClientInit')
        init.version = 1
        init.random = secrets.token_bytes(32)
        commitment = init.cipher_commitments.add()
        commitment.handshake_cipher = P256_SHA512
        commitment.commitment = hashlib.sha512(self._finished).digest()
        init.next_protocol = NEXT_PROTOCOL
        envelope.message_type = 2
        envelope.message_data = init.SerializeToString()
        self.client_init = envelope.SerializeToString()
        return self.client_init

    def finish(self, server_message: bytes) -> HandshakeResult:
        if not self.client_init or self._done:
            raise ValueError('handshake not started or already finished')
        envelope = self._message('securegcm.Ukey2Message')
        envelope.ParseFromString(server_message)
        if envelope.message_type != 3:
            raise ValueError('expected server init')
        init = self._message('securegcm.Ukey2ServerInit')
        init.ParseFromString(envelope.message_data)
        if init.version != 1 or len(init.random) != 32 or init.handshake_cipher != P256_SHA512:
            raise ValueError('unsupported or invalid server init')
        key = self._message('securemessage.GenericPublicKey')
        key.ParseFromString(init.public_key)
        if key.type != 1 or not key.HasField('ec_p256_public_key'):
            raise ValueError('expected P-256 public key')
        x, y = key.ec_p256_public_key.x, key.ec_p256_public_key.y
        if not x or not y or len(x) > 33 or len(y) > 33:
            raise ValueError('invalid P-256 coordinate')
        public = ec.EllipticCurvePublicNumbers(int.from_bytes(x, 'big'), int.from_bytes(y, 'big'), ec.SECP256R1()).public_key()
        secret = self.private_key.exchange(ec.ECDH(), public)
        auth = derive_auth_secret(hashlib.sha256(secret).digest(), self.client_init, server_message)
        self._done = True
        return HandshakeResult(self._finished, secret, auth)


class Responder:
    """UKEY2 v1 P-256 responder; verifies the initiator commitment."""
    def __init__(self):
        self.pool=build_pool()
        self.private_key=ec.generate_private_key(ec.SECP256R1())
        self.client_init=b'';self.server_init=b'';self.commitment=b'';self._done=False

    def _message(self,name):
        return message_type(self.pool,name)()

    def start(self, client_message: bytes) -> bytes:
        if self.client_init: raise ValueError('handshake already started')
        outer=self._message('securegcm.Ukey2Message');outer.ParseFromString(client_message)
        if outer.message_type!=2: raise ValueError('expected client init')
        init=self._message('securegcm.Ukey2ClientInit');init.ParseFromString(outer.message_data)
        if init.version!=1 or len(init.random)!=32 or init.next_protocol!=NEXT_PROTOCOL:
            raise ValueError('unsupported client init')
        commitments=[x.commitment for x in init.cipher_commitments if x.handshake_cipher==P256_SHA512]
        if len(commitments)!=1 or len(commitments[0])!=64: raise ValueError('invalid P-256 commitment')
        self.client_init=client_message;self.commitment=commitments[0]
        numbers=self.private_key.public_key().public_numbers()
        key=self._message('securemessage.GenericPublicKey');key.type=1
        key.ec_p256_public_key.x=_integer(numbers.x);key.ec_p256_public_key.y=_integer(numbers.y)
        init_reply=self._message('securegcm.Ukey2ServerInit')
        init_reply.version=1;init_reply.random=secrets.token_bytes(32)
        init_reply.handshake_cipher=P256_SHA512;init_reply.public_key=key.SerializeToString()
        reply=self._message('securegcm.Ukey2Message');reply.message_type=3;reply.message_data=init_reply.SerializeToString()
        self.server_init=reply.SerializeToString()
        return self.server_init

    def finish(self, client_finished: bytes) -> HandshakeResult:
        if not self.server_init or self._done: raise ValueError('handshake not started or already finished')
        if not secrets.compare_digest(hashlib.sha512(client_finished).digest(),self.commitment):
            raise ValueError('client key commitment mismatch')
        envelope=self._message('securegcm.Ukey2Message');envelope.ParseFromString(client_finished)
        if envelope.message_type!=4: raise ValueError('expected client finish')
        finished=self._message('securegcm.Ukey2ClientFinished');finished.ParseFromString(envelope.message_data)
        key=self._message('securemessage.GenericPublicKey');key.ParseFromString(finished.public_key)
        if key.type!=1 or not key.HasField('ec_p256_public_key'): raise ValueError('expected P-256 public key')
        x,y=key.ec_p256_public_key.x,key.ec_p256_public_key.y
        if not x or not y or len(x)>33 or len(y)>33: raise ValueError('invalid P-256 coordinate')
        public=ec.EllipticCurvePublicNumbers(int.from_bytes(x,'big'),int.from_bytes(y,'big'),ec.SECP256R1()).public_key()
        secret=self.private_key.exchange(ec.ECDH(),public)
        auth=derive_auth_secret(hashlib.sha256(secret).digest(),self.client_init,self.server_init)
        self._done=True
        return HandshakeResult(client_finished,secret,auth)
