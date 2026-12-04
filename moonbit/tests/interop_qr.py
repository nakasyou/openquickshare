"""End-to-end QR sender interoperability with the existing Python stack.

The test uses loopback TCP and a temporary mDNS service. It independently
checks the QR MAC and verifies the sender's P-256 signature with cryptography.
"""
import asyncio
import base64
import hashlib
import hmac
from pathlib import Path
import socket
import sys
import tempfile

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, utils
from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from openquickshare.receive import Receiver
from openquickshare.cloud_transfer import key_from_link
from openquickshare.key_derivation import hkdf_sha256
from openquickshare.lan import SERVICE_TYPE

BIN = ROOT / 'moonbit/_build/native/debug/build/cmd/qr/qr.exe'

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

async def main():
    expected = b'QR authenticated transfer\n' * 1024
    done = asyncio.get_running_loop().create_future()
    payload = None
    async def handle(reader, writer):
        receiver = Receiver(reader, writer, Path('.'))
        try:
            auth = await receiver.connect_incoming()
            mac = hmac.new(hkdf_sha256(payload, b'', b'authKey', 16), auth, hashlib.sha256).digest()[:16]
            paired = receiver.Share(version=1)
            paired.v1.type = 3
            paired.v1.paired_key_encryption.signed_data = b'x' * 72
            paired.v1.paired_key_encryption.secret_id_hash = b'y' * 6
            paired.v1.paired_key_encryption.qr_code_handshake_data = mac
            await receiver.send_share(paired)
            remote = await receiver.receive_share()
            assert remote.v1.type == 3
            sig = remote.v1.paired_key_encryption.qr_code_handshake_data
            assert len(sig) == 64
            key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), payload[2:])
            key.verify(utils.encode_dss_signature(int.from_bytes(sig[:32], 'big'), int.from_bytes(sig[32:], 'big')), auth, ec.ECDSA(hashes.SHA256()))
            assert (await receiver.receive_share()).v1.paired_key_result.status == 1
            result = receiver.Share(version=1)
            result.v1.type = 4
            result.v1.paired_key_result.status = 3
            result.v1.paired_key_result.os_type = 4
            await receiver.send_share(result)
            offer = await receiver.receive_share()
            assert offer.v1.type == 1
            metadata = list(offer.v1.introduction.file_metadata)
            assert len(metadata) == 1 and metadata[0].size == len(expected)
            reply = receiver.Share(version=1)
            reply.v1.type = 2
            reply.v1.connection_response.status = 1
            await receiver.send_share(reply)
            data = bytearray()
            while True:
                frame = await receiver._recv_frame()
                if frame.v1.type != 3: continue
                packet = frame.v1.payload_transfer
                if packet.packet_type != 1 or packet.payload_header.id != metadata[0].payload_id: continue
                assert packet.payload_chunk.offset == len(data)
                data.extend(packet.payload_chunk.body)
                if packet.payload_chunk.flags & 1: break
            assert data == expected
            done.set_result(True)
        except BaseException as e:
            if not done.done(): done.set_exception(e)
        finally:
            await receiver.close()

    with tempfile.TemporaryDirectory(prefix='oqs-qr-interop-') as temp:
        path = Path(temp) / 'qr-test.txt'
        path.write_bytes(expected)
        server = await asyncio.start_server(handle, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        process = await asyncio.create_subprocess_exec(str(BIN), str(path), stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            while True:
                line = await asyncio.wait_for(process.stdout.readline(), 15)
                if not line: raise RuntimeError('QR sender exited before showing a link')
                if line.startswith(b'Nearby link: '):
                    payload = key_from_link(line.decode().strip().split(' ', 2)[2])
                    break
            context = hkdf_sha256(payload, b'', b'advertisingContext', 16)
            endpoint_info = b'\x30' + b'\x00' * 16 + b'\x01\x10' + context
            label = b64(b'\x23TST1\xfc\x9f\x5e\x00\x00')
            info = AsyncServiceInfo(SERVICE_TYPE, label + '.' + SERVICE_TYPE,
                                    addresses=[socket.inet_aton('127.0.0.1')], port=port,
                                    properties={b'n': b64(endpoint_info).encode()}, server='oqs-qr-test.local.')
            async with AsyncZeroconf() as zc:
                await zc.async_register_service(info)
                try:
                    await asyncio.wait_for(done, 30)
                    out, err = await asyncio.wait_for(process.communicate(), 10)
                    if process.returncode:
                        raise RuntimeError(f'QR sender exit {process.returncode}: {out!r} {err!r}')
                    print(out.decode(), end='')
                    print('QR receiver MAC, ECDSA proof, and file content verified.')
                finally:
                    await zc.async_unregister_service(info)
        finally:
            if process.returncode is None:
                process.terminate()
                await process.wait()
            server.close()
            await server.wait_closed()

if __name__ == '__main__': asyncio.run(main())
