"""Check whether an authenticated peer's handshake matches synced public certificates."""
import asyncio
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.serialization import load_der_public_key
from openquickshare.certificates import load_certificates
from openquickshare.lan import scan
from openquickshare.protocol import message_type
from openquickshare.transfer import Sender
from openquickshare.windows_credentials import read_client

async def main():
    peers=await scan(4)
    if not peers: raise RuntimeError('no LAN peer')
    sender=Sender(peers[0])
    try:
        auth=await sender.connect()
        frame=await sender.receive_share()
        if frame.v1.type!=3: raise ValueError('unexpected share frame')
        paired=frame.v1.paired_key_encryption
        certs=load_certificates(read_client()[0])
        for certificate in certs:
            key=load_der_public_key(certificate.public_key)
            for role in (1,2):
                for label,signature in [('primary',paired.signed_data),('optional',paired.optional_signed_data)]:
                    if not signature: continue
                    try:
                        key.verify(signature,bytes([role])+auth,ec.ECDSA(hashes.SHA256()))
                        print('MATCH:',label,'role:',role)
                    except InvalidSignature: pass
                    except ValueError: pass
        print('Checked certificates:',len(certs))
    finally: await sender.close()

if __name__=='__main__':asyncio.run(main())
