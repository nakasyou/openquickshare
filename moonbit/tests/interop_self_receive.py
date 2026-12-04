"""Verify Python and MoonBit mutual self-share proofs over localhost.

Uses the already configured local account and never prints credentials.
"""
import asyncio
import os
from pathlib import Path
import socket
import sys
import tempfile
from types import SimpleNamespace

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from openquickshare.private_identity import local_endpoint_info, paired_message
from openquickshare.transfer import Sender

BIN = ROOT / 'moonbit/_build/native/debug/build/cmd/self_receive/self_receive.exe'
WRAPPER = ROOT / 'moonbit/scripts/run-native'
WINDOWS = ROOT / 'workspaces/windows/extracted/NearbyShareExe'

async def main():
    with tempfile.TemporaryDirectory(prefix='oqs-self-interop-') as tmp:
        base = Path(tmp)
        incoming = base / 'received'
        paths = [base / 'one.txt', base / 'two.txt']
        for index, path in enumerate(paths):
            path.write_text('self share test %d\n' % index)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        env = {**os.environ, 'OQS_LISTEN': f'127.0.0.1:{port}'}
        proc = await asyncio.create_subprocess_exec(str(ROOT / 'moonbit/scripts/openquickshare'), 'receive-lan', '--once', str(incoming), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env)
        try:
            peer = SimpleNamespace(addresses=['127.0.0.1'], port=port, endpoint_info=local_endpoint_info())
            sender = Sender(peer)
            for _ in range(200):
                if proc.returncode is not None:
                    raise RuntimeError('MoonBit self receiver exited prematurely')
                try:
                    await sender.connect()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(.05)
            else:
                raise RuntimeError('MoonBit self receiver did not listen')
            try:
                await sender.negotiate()
                if not sender.self_share:
                    raise RuntimeError('Python could not verify MoonBit self-share identity')
                await sender.send_files(paths)
            finally:
                await sender.close()
            stdout, stderr = await asyncio.wait_for(proc.communicate(), 30)
            if proc.returncode:
                raise RuntimeError(f'MoonBit self receiver failed: {stdout!r} {stderr!r}')
            if b'Verified same-account device; accepting automatically.' not in stdout:
                raise RuntimeError('MoonBit did not automatically accept the verified peer')
            assert all((incoming / p.name).read_bytes() == p.read_bytes() for p in paths)
            print('Python and MoonBit mutually verified the existing account and automatically transferred two files.')
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()

async def rejects_forged_peer():
    with tempfile.TemporaryDirectory(prefix='oqs-self-reject-') as tmp:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        proc = await asyncio.create_subprocess_exec(str(WRAPPER), str(BIN), '--once', str(WINDOWS), f'127.0.0.1:{port}', tmp, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        sender = Sender(SimpleNamespace(addresses=['127.0.0.1'], port=port, endpoint_info=local_endpoint_info()))
        try:
            for _ in range(200):
                try:
                    await sender.connect()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(.05)
            else:
                raise RuntimeError('MoonBit self receiver did not listen')
            assert (await sender.receive_share()).v1.type == 3
            paired = sender.Share(version=1)
            paired.v1.type = 3
            proof = paired.v1.paired_key_encryption
            paired_message(proof, sender.auth_secret, 1, sender.peer.endpoint_info)
            proof.optional_signed_data = proof.signed_data
            proof.signed_data = os.urandom(72)
            proof.secret_id_hash = os.urandom(6)
            await sender.send_share(paired)
            result = sender.Share(version=1)
            result.v1.type = 4
            result.v1.paired_key_result.status = 1
            result.v1.paired_key_result.os_type = 4
            await sender.send_share(result)
            actual_result = await sender.receive_share()
            assert actual_result.v1.paired_key_result.status != 1
            offer = sender.Share(version=1)
            offer.v1.type = 1
            item = offer.v1.introduction.text_metadata.add()
            item.text_title = 'Test'
            item.type = 1
            item.id = item.payload_id = 52
            item.size = 4
            offer.v1.introduction.start_transfer = True
            await sender.send_share(offer)
            response = await sender.receive_share()
            assert response.v1.connection_response.status == 2
            stdout, _ = await asyncio.wait_for(proc.communicate(), 15)
            assert b'Peer signature matches a synchronized certificate; compare the PIN.' in stdout
            assert b'Accept these files?' in stdout
            assert b'accepting automatically' not in stdout
            assert not (Path(tmp) / 'received-text.txt').exists()
            print('A valid alternate signature without the secret proof was not automatically accepted.')
        finally:
            await sender.close()
            if proc.returncode is None:
                proc.kill()
                await proc.wait()

async def accepts_valid_optional_signature():
    with tempfile.TemporaryDirectory(prefix='oqs-self-optional-') as tmp:
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        proc = await asyncio.create_subprocess_exec(str(WRAPPER), str(BIN), '--once', str(WINDOWS), f'127.0.0.1:{port}', tmp, stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE)
        peer_info = local_endpoint_info()
        sender = Sender(SimpleNamespace(addresses=['127.0.0.1'], port=port, endpoint_info=peer_info))
        try:
            for _ in range(200):
                try:
                    await sender.connect()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(.05)
            else:
                raise RuntimeError('MoonBit self receiver did not listen')
            assert (await sender.receive_share()).v1.type == 3
            paired = sender.Share(version=1)
            paired.v1.type = 3
            proof = paired.v1.paired_key_encryption
            paired_message(proof, sender.auth_secret, 1, peer_info)
            proof.optional_signed_data = proof.signed_data
            proof.signed_data = os.urandom(72)
            await sender.send_share(paired)
            result = sender.Share(version=1)
            result.v1.type = 4
            result.v1.paired_key_result.status = 1
            result.v1.paired_key_result.os_type = 4
            await sender.send_share(result)
            assert (await sender.receive_share()).v1.paired_key_result.status == 1
            offer = sender.Share(version=1)
            offer.v1.type = 1
            item = offer.v1.introduction.text_metadata.add()
            item.text_title = 'Test'
            item.type = 1
            item.id = item.payload_id = 53
            item.size = 4
            offer.v1.introduction.start_transfer = True
            await sender.send_share(offer)
            assert (await sender.receive_share()).v1.connection_response.status == 1
            await sender._payload(53, 1, 4, b'test', 0, False, 0)
            await sender._payload(53, 1, 4, b'', 4, True, 1)
            assert (await sender._recv_frame()).v1.payload_transfer.control_message.event == 3
            stdout, stderr = await asyncio.wait_for(proc.communicate(), 15)
            if proc.returncode:
                raise RuntimeError(f'Optional signature transfer failed: {stdout!r} {stderr!r}')
            assert b'accepting automatically' in stdout
            assert (Path(tmp) / 'received-text.txt').read_bytes() == b'test'
            print('Valid optional signature and self-share secret proof accepted.')
        finally:
            await sender.close()
            if proc.returncode is None:
                proc.kill()
                await proc.wait()

async def all_checks():
    await main()
    await rejects_forged_peer()
    await accepts_valid_optional_signature()

if __name__ == '__main__':
    asyncio.run(all_checks())
