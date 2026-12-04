"""Check that LAN listening survives a bad connection and two transfers."""
import asyncio
import os
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from openquickshare.transfer import Sender
import openquickshare.private_identity

BIN = ROOT / 'moonbit/_build/native/debug/build/cmd/receive/receive.exe'

async def send(port, path, text=None):
    sender = Sender(SimpleNamespace(addresses=['127.0.0.1'], port=port))
    await sender.connect()
    try:
        assert (await sender.receive_share()).v1.type == 3
        paired = sender.Share(version=1)
        paired.v1.type = 3
        paired.v1.paired_key_encryption.signed_data = os.urandom(72)
        paired.v1.paired_key_encryption.secret_id_hash = os.urandom(6)
        await sender.send_share(paired)
        result = sender.Share(version=1)
        result.v1.type = 4
        result.v1.paired_key_result.status = 3
        result.v1.paired_key_result.os_type = 4
        await sender.send_share(result)
        assert (await sender.receive_share()).v1.type == 4
        if text is None:
            await sender.send_files([path])
        else:
            offer = sender.Share(version=1)
            offer.v1.type = 1
            item = offer.v1.introduction.text_metadata.add()
            item.text_title = 'Test'
            item.type = 1
            item.payload_id = 44
            item.id = 44
            item.size = len(text)
            offer.v1.introduction.start_transfer = True
            await sender.send_share(offer)
            assert (await sender.receive_share()).v1.connection_response.status == 1
            await sender._payload(44, 1, len(text), text, 0, False, 0)
            await sender._payload(44, 1, len(text), b'', len(text), True, 1)
            ack = await sender._recv_frame(30)
            assert ack.v1.payload_transfer.control_message.event == 3
    finally:
        await sender.close()

async def main():
    with tempfile.TemporaryDirectory(prefix='oqs-persistent-') as tmp:
        root = Path(tmp)
        out = root / 'out'
        out.mkdir()
        paths = [root / 'first.txt', root / 'second.txt']
        for index, path in enumerate(paths):
            path.write_bytes(('transfer-%d' % index).encode())
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        proc = await asyncio.create_subprocess_exec(str(BIN), f'127.0.0.1:{port}', str(out), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        try:
            proc.stdin.write(b'y\ny\ny\n')
            await proc.stdin.drain()
            openquickshare.private_identity.local_endpoint_info = lambda name: b'\x22' + os.urandom(16) + bytes([len(name)]) + name.encode()
            for _ in range(100):
                try:
                    _, writer = await asyncio.open_connection('127.0.0.1', port)
                    writer.close()
                    await writer.wait_closed()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(.05)
            else:
                raise RuntimeError('receiver did not listen')
            # An idle client must be disconnected before another sender is served.
            stalled_reader, stalled = await asyncio.open_connection('127.0.0.1', port)
            assert await asyncio.wait_for(stalled_reader.read(1), 20) == b''
            for path in paths:
                await asyncio.wait_for(send(port, path), 35)
                assert (out / path.name).read_bytes() == path.read_bytes()
            stalled.close()
            await stalled.wait_closed()
            text = 'MoonBit transfer text ✓'.encode()
            await asyncio.wait_for(send(port, None, text), 30)
            assert (out / 'received-text.txt').read_bytes() == text
            assert proc.returncode is None
            print('Receiver recovered from disconnected and stalled clients and accepted two files and text in consecutive transfers.')
        finally:
            if proc.returncode is None:
                proc.terminate()
                await proc.wait()

if __name__ == '__main__':
    asyncio.run(main())
