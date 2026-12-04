import hashlib
import unittest
from cryptography.hazmat.primitives.asymmetric import ec
from openquickshare.protocol import message_type
from openquickshare.ukey2 import Initiator, _integer

class UkeyTests(unittest.TestCase):
    def test_init_commitment_and_ecdh(self):
        client = Initiator()
        wire = client.start()
        envelope_type = message_type(client.pool, 'securegcm.Ukey2Message')
        init_type = message_type(client.pool, 'securegcm.Ukey2ClientInit')
        envelope = envelope_type.FromString(wire)
        init = init_type.FromString(envelope.message_data)
        self.assertEqual(init.cipher_commitments[0].commitment, hashlib.sha512(client._finished).digest())
        server_private = ec.generate_private_key(ec.SECP256R1())
        public = server_private.public_key().public_numbers()
        key_type = message_type(client.pool, 'securemessage.GenericPublicKey')
        key = key_type(type=1)
        key.ec_p256_public_key.x = _integer(public.x)
        key.ec_p256_public_key.y = _integer(public.y)
        server_type = message_type(client.pool, 'securegcm.Ukey2ServerInit')
        response = server_type(version=1, random=bytes(32), handshake_cipher=100, public_key=key.SerializeToString())
        wire_response = envelope_type(message_type=3, message_data=response.SerializeToString()).SerializeToString()
        result = client.finish(wire_response)
        self.assertEqual(result.shared_secret, server_private.exchange(ec.ECDH(), client.private_key.public_key()))
        self.assertEqual(len(result.auth_secret), 32)
        with self.assertRaises(ValueError): client.finish(wire_response)

    def test_reject_wrong_message(self):
        client = Initiator()
        client.start()
        with self.assertRaises(ValueError): client.finish(b'')

class ResponderTests(unittest.TestCase):
    def test_handshake_and_commitment(self):
        from openquickshare.ukey2 import Responder
        client=Initiator();server=Responder()
        reply=server.start(client.start())
        c=client.finish(reply);s=server.finish(c.client_finished)
        self.assertEqual(c.shared_secret,s.shared_secret)
        self.assertEqual(c.auth_secret,s.auth_secret)

    def test_reject_altered_finish(self):
        from openquickshare.ukey2 import Responder
        client=Initiator();server=Responder()
        reply=server.start(client.start());c=client.finish(reply)
        with self.assertRaises(ValueError): server.finish(c.client_finished+b'\x00')
