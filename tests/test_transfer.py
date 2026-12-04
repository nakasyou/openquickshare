import asyncio
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
from openquickshare.lan import LanPeer
from openquickshare.receive import Receiver
from openquickshare.transfer import Sender

class TransferTests(unittest.IsolatedAsyncioTestCase):
    async def test_multiple_files_in_one_transfer(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); first=root/'one.txt';second=root/'two.bin'
            first.write_bytes(b'first');second.write_bytes(b'second'*20000)
            done=asyncio.get_running_loop().create_future()
            async def handle(reader,writer):
                receiver=Receiver(reader,writer,root/'out')
                try:
                    await receiver.connect_incoming();done.set_result(await receiver.receive_file())
                except Exception as exc:
                    if not done.done():done.set_exception(exc)
                finally:await receiver.close()
            server=await asyncio.start_server(handle,'127.0.0.1',0)
            peer=Sender(LanPeer('TEST','test',('127.0.0.1',),server.sockets[0].getsockname()[1],b''))
            try:
                with patch('builtins.input',return_value='y'), \
                     patch('openquickshare.private_identity.identity_context',return_value=(None,[])), \
                     patch('openquickshare.certificates.verify_cached_peer',return_value=False):
                    await peer.connect();await peer.negotiate();await peer.send_files([first,second])
                    received=await asyncio.wait_for(done,5)
                self.assertEqual({p.name for p in received},{first.name,second.name})
                self.assertEqual((root/'out'/first.name).read_bytes(),first.read_bytes())
                self.assertEqual((root/'out'/second.name).read_bytes(),second.read_bytes())
            finally:
                await peer.close();server.close();await server.wait_closed()

    async def test_file_transfer_over_loopback(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); source=root/'source.txt';source.write_bytes(b'test-data'*10000)
            destination=root/'out';done=asyncio.get_running_loop().create_future()
            async def handle(reader,writer):
                peer=Receiver(reader,writer,destination)
                try:
                    await peer.connect_incoming()
                    done.set_result(await peer.receive_file())
                except Exception as exc:
                    if not done.done(): done.set_exception(exc)
                finally: await peer.close()
            server=await asyncio.start_server(handle,'127.0.0.1',0)
            port=server.sockets[0].getsockname()[1]
            peer=Sender(LanPeer('TEST','test',('127.0.0.1',),port,b''))
            try:
                with patch('builtins.input',return_value='y'), \
                     patch('openquickshare.private_identity.identity_context',return_value=(None,[])), \
                     patch('openquickshare.certificates.verify_cached_peer',return_value=False):
                    await peer.connect();await peer.negotiate()
                    await asyncio.wait_for(peer.send_file(source),15)
                    target=await asyncio.wait_for(done,5)
                self.assertEqual(target.read_bytes(),source.read_bytes())
            finally:
                await peer.close();server.close();await server.wait_closed()

    async def test_self_share_is_accepted_without_prompt(self):
        from openquickshare.private_identity import create_identity, active_private_certificates, encrypted_metadata_key
        from tests.test_private_identity import template
        with patch('openquickshare.private_identity.load_certificates',return_value=[template()]):
            identity=create_identity('test')
        cert=active_private_certificates(identity)[0][0]
        endpoint_info=b'\x22'+encrypted_metadata_key(cert)+b'\x04test'
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp); source=root/'source.txt';source.write_bytes(b'verified self share')
            done=asyncio.get_running_loop().create_future()
            async def handle(reader,writer):
                receiver=Receiver(reader,writer,root/'out')
                try:
                    await receiver.connect_incoming()
                    done.set_result(await receiver.receive_file())
                except Exception as exc:
                    if not done.done():done.set_exception(exc)
                finally:await receiver.close()
            server=await asyncio.start_server(handle,'127.0.0.1',0)
            peer=Sender(LanPeer('TEST','test',('127.0.0.1',),server.sockets[0].getsockname()[1],endpoint_info))
            try:
                with patch('openquickshare.private_identity.identity_context',return_value=(identity,[cert])), \
                     patch('builtins.input',side_effect=AssertionError('unexpected approval prompt')):
                    await peer.connect();await peer.negotiate();await peer.send_file(source)
                    target=await asyncio.wait_for(done,5)
                self.assertEqual(target.read_bytes(),source.read_bytes())
            finally:
                await peer.close();server.close();await server.wait_closed()
