"""Verify that a receiver-reported file failure reaches the MoonBit caller."""
import asyncio
import os
from pathlib import Path
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT))
from openquickshare.receive import Receiver

BIN = ROOT / 'moonbit/_build/native/debug/build/cmd/oqs/oqs.exe'

async def main():
    expected = {'one.bin': b'test data'}
    done = asyncio.get_running_loop().create_future()

    async def handle(reader, writer):
        receiver = Receiver(reader, writer, Path('.'))
        try:
            await receiver.connect_incoming()
            paired = receiver.Share(version=1)
            paired.v1.type = 3
            paired.v1.paired_key_encryption.signed_data = os.urandom(72)
            paired.v1.paired_key_encryption.secret_id_hash = os.urandom(6)
            await receiver.send_share(paired)
            assert (await receiver.receive_share()).v1.type == 3
            result = receiver.Share(version=1)
            result.v1.type = 4
            result.v1.paired_key_result.status = 3
            result.v1.paired_key_result.os_type = 4
            await receiver.send_share(result)
            assert (await receiver.receive_share()).v1.type == 4
            offer = await receiver.receive_share()
            assert offer.v1.type == 1
            metadata = list(offer.v1.introduction.file_metadata)
            assert {f.name for f in metadata} == set(expected)
            pending = {f.payload_id: [f.name, f.size, bytearray()] for f in metadata}
            response = receiver.Share(version=1)
            response.v1.type = 2
            response.v1.connection_response.status = 1
            await receiver.send_share(response)
            completed = {}
            while pending:
                frame = await receiver._recv_frame()
                assert frame.v1.type == 3
                packet = frame.v1.payload_transfer
                assert packet.packet_type == 1 and packet.payload_header.type == 2
                name, size, data = pending[packet.payload_header.id]
                assert packet.payload_header.total_size == size
                assert packet.payload_chunk.offset == len(data)
                data.extend(packet.payload_chunk.body)
                if packet.payload_chunk.flags & 1:
                    assert len(data) == size
                    completed[name] = bytes(data)
                    del pending[packet.payload_header.id]
            assert completed == expected
            failure = receiver.Frame(version=1)
            failure.v1.type = 3
            failure.v1.payload_transfer.packet_type = 2
            failure.v1.payload_transfer.payload_header.id = metadata[0].payload_id
            failure.v1.payload_transfer.control_message.event = 1
            await receiver._send_frame(failure)
            done.set_result(True)
        except BaseException as exc:
            if not done.done(): done.set_exception(exc)
        finally:
            await receiver.close()

    with tempfile.TemporaryDirectory(prefix='oqs-interop-') as tmp:
        paths = []
        for name, data in expected.items():
            path = Path(tmp) / name
            path.write_bytes(data)
            paths.append(str(path))
        server = await asyncio.start_server(handle, '127.0.0.1', 0)
        port = server.sockets[0].getsockname()[1]
        try:
            process = await asyncio.create_subprocess_exec(
                str(BIN), '127.0.0.1', str(port), *paths,
                stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
                stderr=asyncio.subprocess.PIPE)
            stdout, stderr = await asyncio.wait_for(process.communicate(b'y\n'), 30)
            if process.returncode == 0:
                raise RuntimeError(f'MoonBit sender ignored receiver failure: {stdout!r} {stderr!r}')
            if b'not confirm completion' in stdout:
                raise RuntimeError('MoonBit sender treated explicit failure as missing confirmation')
            await asyncio.wait_for(done, 10)
            print(stdout.decode(), end='')
            print('MoonBit sender reported the receiver failure as an error.')
        finally:
            server.close()
            await server.wait_closed()

if __name__ == '__main__':
    asyncio.run(main())
