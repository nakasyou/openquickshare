"""Exercise MoonBit self-share sending against the Python receiver on localhost."""
import asyncio
import base64
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from openquickshare.private_identity import local_endpoint_info
from openquickshare.receive import Receiver

BIN = ROOT / 'moonbit/_build/native/debug/build/cmd/self_lan_send/self_lan_send.exe'
WRAPPER = ROOT / 'moonbit/scripts/run-native'
WINDOWS = ROOT / 'workspaces/windows/extracted/NearbyShareExe'

def b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b'=').decode()

async def main():
    with tempfile.TemporaryDirectory(prefix='oqs-self-send-') as tmp:
        base = Path(tmp)
        incoming = base / 'received'
        paths = [base / 'one.txt', base / 'two.txt']
        for index, path in enumerate(paths):
            path.write_text('self share send %d\n' % index)
        completed = asyncio.get_running_loop().create_future()
        async def handle(reader, writer):
            receiver = Receiver(reader, writer, incoming)
            try:
                await receiver.connect_incoming()
                await receiver.receive_file()
                if not receiver.self_share:
                    raise RuntimeError('Python did not authenticate the sender')
                completed.set_result(True)
            except BaseException as error:
                if not completed.done():
                    completed.set_exception(error)
            finally:
                await receiver.close()
        server = await asyncio.start_server(handle, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        try:
            label = b64(b'\x23TEST\xfc\x9f\x5e\x00\x00')
            endpoint = b64(local_endpoint_info())
            browse = base / 'avahi-browse'
            browse.write_text('#!/bin/sh\nprintf \'%s\\n\' \'=;lo;IPv4;'+label+';_FC9F5ED42C8A._tcp;local;fake.local;127.0.0.1;'+str(port)+';"n='+endpoint+'"\'\n')
            browse.chmod(0o700)
            env = os.environ.copy()
            env['PATH'] = str(base) + os.pathsep + env['PATH']
            proc = await asyncio.create_subprocess_exec(str(ROOT / 'moonbit/scripts/openquickshare'), 'send-lan', 'TEST', *map(str, paths), stdin=asyncio.subprocess.DEVNULL, stdout=asyncio.subprocess.PIPE, stderr=asyncio.subprocess.PIPE, env=env)
            stdout, stderr = await asyncio.wait_for(proc.communicate(), 60)
            if proc.returncode:
                raise RuntimeError(f'MoonBit self sender failed: {stdout!r} {stderr!r}')
            await asyncio.wait_for(completed, 15)
            assert b'Verified same-account device; sending without PIN confirmation.' in stdout
            assert all((incoming / p.name).read_bytes() == p.read_bytes() for p in paths)
            print('MoonBit and Python mutually verified self-share and transferred two files.')
        finally:
            server.close()
            await server.wait_closed()

if __name__ == '__main__':
    asyncio.run(main())
