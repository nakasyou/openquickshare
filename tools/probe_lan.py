"""Diagnostic handshake against a discovered consenting device."""
import asyncio
import os
import secrets
import hashlib
import hmac
from openquickshare.key_derivation import hkdf_sha256
from openquickshare.secure_channel import directional_keys, decrypt, encrypt
import struct
from openquickshare.lan import scan
from openquickshare.protocol import build_pool, message_type
from openquickshare.ukey2 import Initiator

async def send(writer, value):
    writer.write(struct.pack('>I', len(value)) + value)
    await writer.drain()

async def recv(reader):
    n = struct.unpack('>I', await asyncio.wait_for(reader.readexactly(4), 10))[0]
    if n > 1024*1024: raise ValueError('unexpected frame size')
    return await asyncio.wait_for(reader.readexactly(n), 10)

async def main():
    peers = await scan(3)
    if not peers: raise RuntimeError('no LAN peer found')
    peer = peers[0]
    host = next(a for a in peer.addresses if '.' in a)
    pool = build_pool()
    frame = message_type(pool, 'location.nearby.connections.OfflineFrame')
    request = frame(version=1); request.v1.type=1
    name=b'OpenQuickShare'
    req=request.v1.connection_request
    req.endpoint_id='PY01';req.endpoint_name=name.decode()
    req.endpoint_info=b'\x22'+os.urandom(16)+bytes([len(name)])+name
    req.nonce=secrets.randbelow(0x7fffffff);req.mediums.append(5)
    ukey=Initiator()
    reader, writer = await asyncio.open_connection(host, peer.port)
    try:
        await send(writer,request.SerializeToString())
        await send(writer,ukey.start())
        server_init = await recv(reader)
        result = ukey.finish(server_init)
        await send(writer,result.client_finished)
        peer_response = frame.FromString(await recv(reader))
        print('Peer connection status:',peer_response.v1.connection_response.response)
        response=frame(version=1);response.v1.type=2
        response.v1.connection_response.status=0
        response.v1.connection_response.response=1
        response.v1.connection_response.os_info.type=100
        await send(writer,response.SerializeToString())
        encrypted = await recv(reader)
        print('Received encrypted message length:',len(encrypted))
        print('Encrypted message structure:',encrypted[:24].hex())
        client_key, server_key = directional_keys(result.shared_secret,ukey.client_init,server_init)
        plain=decrypt(pool,server_key,encrypted)
        print('Decrypted message:', plain.hex())
        d2d=message_type(pool,'securegcm.DeviceToDeviceMessage').FromString(plain)
        print('D2D sequence:',d2d.sequence_number)
        print('Offline frame:',frame.FromString(d2d.message))
        secure_message=message_type(pool,'securemessage.SecureMessage').FromString(encrypted)
        inner=message_type(pool,'securemessage.HeaderAndBody').FromString(secure_message.header_and_body)
        print('Secure header:',inner.header)

        share_cls=message_type(pool,'nearby.sharing.service.proto.Frame')
        first=frame.FromString(d2d.message)
        body=first.v1.payload_transfer.payload_chunk.body
        print('Peer sharing frame:',share_cls.FromString(body))
        share=share_cls(version=1);share.v1.type=3
        share.v1.paired_key_encryption.signed_data=os.urandom(72)
        share.v1.paired_key_encryption.secret_id_hash=os.urandom(6)
        content=share.SerializeToString(); payload_id=secrets.randbits(63)
        async def payload_chunk(chunk,flags,seq):
            out=frame(version=1);out.v1.type=3
            p=out.v1.payload_transfer;p.packet_type=1
            p.payload_header.id=payload_id;p.payload_header.type=1;p.payload_header.total_size=len(content)
            p.payload_chunk.flags=flags;p.payload_chunk.offset=len(content) if flags else 0;p.payload_chunk.body=chunk
            d=message_type(pool,'securegcm.DeviceToDeviceMessage')(message=out.SerializeToString(),sequence_number=seq)
            await send(writer,encrypt(pool,client_key,d.SerializeToString()))
        await payload_chunk(content,0,1)
        await payload_chunk(b'',1,2)
        paired=share_cls(version=1);paired.v1.type=4
        paired.v1.paired_key_result.status=3
        paired.v1.paired_key_result.os_type=4
        content=paired.SerializeToString();payload_id=secrets.randbits(63)
        await payload_chunk(content,0,3);await payload_chunk(b'',1,4)
        intro=share_cls(version=1);intro.v1.type=1
        meta=intro.v1.introduction.file_metadata.add();meta.name='openquickshare-test.txt';meta.size=20;meta.payload_id=1234567;meta.id=1234567;meta.mime_type='text/plain'
        intro.v1.introduction.start_transfer=True
        content=intro.SerializeToString();payload_id=secrets.randbits(63)
        await payload_chunk(content,0,5);await payload_chunk(b'',1,6)
        for _ in range(8):
            try:
                raw=await asyncio.wait_for(recv(reader),5)
                decoded=message_type(pool,'securegcm.DeviceToDeviceMessage').FromString(decrypt(pool,server_key,raw))
                f=frame.FromString(decoded.message)
                print('Incoming seq',decoded.sequence_number,'frame',f)
            except Exception as exc:
                print('Follow-up ended',type(exc).__name__,str(exc));break
    finally:
        writer.close();await writer.wait_closed()

if __name__ == '__main__': asyncio.run(main())
