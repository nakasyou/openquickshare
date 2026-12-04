"""Exercise MoonBit LAN receiver using the existing Python sender stack."""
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

BIN = ROOT / 'moonbit/scripts/openquickshare'

async def main():
    expected = {'one.bin': bytes(range(256)) * 400, 'empty.bin': b''}
    with tempfile.TemporaryDirectory(prefix='oqs-interop-') as tmp:
        root = Path(tmp)
        output = root / 'out'
        paths = []
        for name, data in expected.items():
            path = root / name
            path.write_bytes(data)
            paths.append(path)
        with socket.socket() as sock:
            sock.bind(('127.0.0.1', 0))
            port = sock.getsockname()[1]
        env = {**os.environ, 'OQS_LISTEN': f'127.0.0.1:{port}', 'OQS_WINDOWS_EXE': str(root / 'missing-windows-exe')}
        proc = await asyncio.create_subprocess_exec(str(BIN), 'receive-lan', '--once', '--advertise-ip', '127.0.0.1', str(output), stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env)
        communication = asyncio.create_task(proc.communicate(b'y\n'))
        try:
            openquickshare.private_identity.local_endpoint_info = lambda name: b'\x22' + os.urandom(16) + bytes([len(name)]) + name.encode()
            sender = Sender(SimpleNamespace(addresses=['127.0.0.1'], port=port))
            for attempt in range(100):
                try:
                    await sender.connect()
                    break
                except ConnectionRefusedError:
                    await asyncio.sleep(0.05)
            else:
                raise RuntimeError('MoonBit receiver did not listen')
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
                await sender.send_files(paths)
            finally:
                await sender.close()
            stdout, stderr = await asyncio.wait_for(communication, 30)
            if proc.returncode:
                raise RuntimeError(f'MoonBit receiver exited {proc.returncode}: {stdout!r} {stderr!r}')
            assert {name: (output / name).read_bytes() for name in expected} == expected
            print(stdout.decode(), end='')
            print('MoonBit receiver verified both file contents.')
        finally:
            if proc.returncode is None:
                proc.kill()
                await proc.wait()

if __name__ == '__main__':
    asyncio.run(main())
