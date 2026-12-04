"""Experimental foreground sender for Quick Share over a discovered LAN peer.

Peer account identity is not verified. The receiver must explicitly accept.
"""
from __future__ import annotations
import asyncio
import os
import secrets
import struct
from pathlib import Path
from .protocol import build_pool, message_type
from .secure_channel import directional_keys, encrypt, decrypt
from .ukey2 import Initiator
from .pin import confirmation_pin

MAX_FRAME = 4 * 1024 * 1024

class Sender:
    def __init__(self, peer):
        self.peer=peer;self.pool=build_pool();self.tx_seq=0;self.rx_seq=0;self.medium=5
        self.Frame=message_type(self.pool,'location.nearby.connections.OfflineFrame')
        self.D2D=message_type(self.pool,'securegcm.DeviceToDeviceMessage')
        self.Share=message_type(self.pool,'nearby.sharing.service.proto.Frame')
        self.pending={}

    async def _send_raw(self, data):
        self.writer.write(struct.pack('>I',len(data))+data);await self.writer.drain()

    async def _recv_raw(self, timeout=30):
        n=struct.unpack('>I',await asyncio.wait_for(self.reader.readexactly(4),timeout))[0]
        if not 0 < n <= MAX_FRAME: raise ValueError('invalid frame size')
        return await asyncio.wait_for(self.reader.readexactly(n),timeout)

    async def _send_frame(self, frame):
        self.tx_seq+=1
        msg=self.D2D(message=frame.SerializeToString(),sequence_number=self.tx_seq)
        await self._send_raw(encrypt(self.pool,self.tx_key,msg.SerializeToString()))

    async def _recv_frame(self,timeout=60):
        raw=await self._recv_raw(timeout)
        msg=self.D2D.FromString(decrypt(self.pool,self.rx_key,raw))
        if msg.sequence_number != self.rx_seq+1: raise ValueError('unexpected encrypted sequence number')
        self.rx_seq=msg.sequence_number
        return self.Frame.FromString(msg.message)

    async def connect(self):
        host=next((a for a in self.peer.addresses if '.' in a),None)
        if host is None: raise ValueError('no IPv4 address advertised')
        self.reader,self.writer=await asyncio.wait_for(asyncio.open_connection(host,self.peer.port),10)
        return await self._handshake()

    async def _handshake(self):
        name=b'OpenQuickShare'; frame=self.Frame(version=1);frame.v1.type=1
        req=frame.v1.connection_request;req.endpoint_id='PY01';req.endpoint_name=name.decode()
        from .private_identity import local_endpoint_info
        req.endpoint_info=local_endpoint_info(name.decode())
        req.nonce=secrets.randbelow(0x7fffffff);req.mediums.append(self.medium)
        await self._send_raw(frame.SerializeToString())
        ukey=Initiator();await self._send_raw(ukey.start())
        server_init=await self._recv_raw(10);result=ukey.finish(server_init)
        await self._send_raw(result.client_finished)
        response=self.Frame.FromString(await self._recv_raw(10))
        if response.v1.type != 2 or response.v1.connection_response.response != 1:
            raise ConnectionError('peer rejected connection')
        reply=self.Frame(version=1);reply.v1.type=2;reply.v1.connection_response.status=0
        reply.v1.connection_response.response=1;reply.v1.connection_response.os_info.type=100
        await self._send_raw(reply.SerializeToString())
        self.tx_key,self.rx_key=directional_keys(result.shared_secret,ukey.client_init,server_init)
        self.auth_secret=result.auth_secret
        print(f"Confirmation PIN: {confirmation_pin(result.auth_secret)}",flush=True)
        return result.auth_secret

    async def _payload(self, payload_id, kind, total, data, offset, last, index):
        out=self.Frame(version=1);out.v1.type=3;p=out.v1.payload_transfer;p.packet_type=1
        p.payload_header.id=payload_id;p.payload_header.type=kind;p.payload_header.total_size=total
        p.payload_chunk.flags=1 if last else 0;p.payload_chunk.offset=offset;p.payload_chunk.index=index
        if data: p.payload_chunk.body=data
        await self._send_frame(out)

    async def send_share(self, share):
        data=share.SerializeToString();pid=secrets.randbits(63)
        await self._payload(pid,1,len(data),data,0,False,0)
        await self._payload(pid,1,len(data),b'',len(data),True,1)

    async def receive_share(self,timeout=120):
        while True:
            frame=await self._recv_frame(timeout)
            if frame.v1.type==5:
                if not frame.v1.keep_alive.ack:
                    ack=self.Frame(version=1);ack.v1.type=5
                    ack.v1.keep_alive.ack=True;ack.v1.keep_alive.seq_num=frame.v1.keep_alive.seq_num
                    await self._send_frame(ack)
                continue
            if frame.v1.type!=3: continue
            p=frame.v1.payload_transfer
            if p.packet_type!=1 or p.payload_header.type!=1: continue
            pid=p.payload_header.id;total=p.payload_header.total_size
            if not 0<=total<=MAX_FRAME: raise ValueError('invalid payload size')
            current=self.pending.setdefault(pid,bytearray())
            if p.payload_chunk.offset!=len(current): raise ValueError('invalid payload offset')
            current.extend(p.payload_chunk.body)
            if len(current)>total: raise ValueError('payload exceeds declared size')
            if p.payload_chunk.flags & 1:
                data=self.pending.pop(pid)
                if len(data)!=total: raise ValueError('incomplete payload')
                return self.Share.FromString(bytes(data))

    async def negotiate(self, qr_identity=None):
        remote=await self.receive_share()
        if remote.v1.type!=3: raise ValueError('expected paired-key message')
        if qr_identity is not None:
            if not qr_identity.verify_receiver(self.auth_secret,remote.v1.paired_key_encryption.qr_code_handshake_data):
                raise ValueError('receiver did not authenticate the scanned QR code')
            print('Verified QR code receiver.',flush=True)
        from .certificates import verify_cached_peer
        from .private_identity import paired_message, verified_self_peer
        self.self_share=verified_self_peer(remote.v1.paired_key_encryption,self.auth_secret,2)
        if self.self_share:
            print('Verified same-account device.',flush=True)
        elif verify_cached_peer(remote.v1.paired_key_encryption,self.auth_secret,2):
            print('Peer signature verified against a Google-synchronized certificate.',flush=True)
        else:
            print('Peer certificate not verified; compare the confirmation PIN.',flush=True)
        paired=self.Share(version=1);paired.v1.type=3
        paired_message(paired.v1.paired_key_encryption,self.auth_secret,1,
                       getattr(self.peer,'endpoint_info',b''))
        if qr_identity is not None:
            paired.v1.paired_key_encryption.qr_code_handshake_data=qr_identity.sign_handshake(self.auth_secret)
        await self.send_share(paired)
        response=self.Share(version=1);response.v1.type=4
        response.v1.paired_key_result.status=1 if self.self_share or qr_identity is not None else 3;response.v1.paired_key_result.os_type=4
        await self.send_share(response)
        remote=await self.receive_share()
        if remote.v1.type!=4: raise ValueError('expected paired-key result')
        if qr_identity is not None and remote.v1.paired_key_result.status!=1:
            raise ValueError('receiver rejected QR code authentication')

    async def send_file(self, path: Path):
        return await self.send_files([path])

    async def send_files(self, paths):
        files = [Path(path).resolve(strict=True) for path in paths]
        if not files or any(not path.is_file() for path in files):
            raise ValueError('expected one or more regular files')
        if len({path.name for path in files}) != len(files):
            raise ValueError('file names must be unique')
        entries = [(path, path.stat().st_size, secrets.randbits(63)) for path in files]
        offer=self.Share(version=1);offer.v1.type=1
        for path,size,file_id in entries:
            metadata=offer.v1.introduction.file_metadata.add()
            metadata.name=path.name;metadata.size=size;metadata.payload_id=file_id;metadata.id=file_id
            metadata.mime_type='application/octet-stream'
        offer.v1.introduction.start_transfer=True
        await self.send_share(offer)
        print('Waiting for the receiver to accept the files...',flush=True)
        response=await self.receive_share()
        if response.v1.type!=2 or response.v1.connection_response.status!=1:
            raise ConnectionError('receiver rejected or did not accept the transfer')
        for path,size,file_id in entries:
            offset=0;index=0
            with path.open('rb') as file:
                while chunk:=file.read(64*1024):
                    if offset+len(chunk)>size: raise IOError('file changed during transfer')
                    await self._payload(file_id,2,size,chunk,offset,False,index)
                    offset+=len(chunk);index+=1
            if offset!=size: raise IOError('file changed during transfer')
            await self._payload(file_id,2,size,b'',offset,True,index)
        print('File bytes sent; waiting for receiver confirmation...',flush=True)
        remaining={entry[2] for entry in entries}
        while remaining:
            try:
                frame=await self._recv_frame(30)
            except (asyncio.IncompleteReadError, ConnectionError) as exc:
                from .ble_transport import BlePeerClosed
                if not isinstance(exc,(asyncio.IncompleteReadError,BlePeerClosed)): raise
                print('Peer closed after bytes were sent; verify completion on the receiver.',flush=True)
                return
            if frame.v1.type==5:
                if not frame.v1.keep_alive.ack:
                    ack=self.Frame(version=1);ack.v1.type=5;ack.v1.keep_alive.ack=True
                    ack.v1.keep_alive.seq_num=frame.v1.keep_alive.seq_num
                    await self._send_frame(ack)
            elif frame.v1.type==3:
                p=frame.v1.payload_transfer
                if p.payload_header.id in remaining:
                    if p.control_message.event in (1,2): raise ConnectionError('receiver reported transfer failure')
                    if p.control_message.event==3 or p.packet_type==3: remaining.discard(p.payload_header.id)


    async def close(self):
        if hasattr(self,'writer'):
            self.writer.close()
            try: await self.writer.wait_closed()
            except OSError: pass


class BleSender(Sender):
    def __init__(self,address,advertisement=None,connect_timeout=20):
        super().__init__(None)
        self.address=address
        self.advertisement=advertisement
        self.connect_timeout=connect_timeout
        self.medium=4

    async def connect(self):
        from .ble_transport import BleTransport
        from .discovery import endpoint_info, scan
        from types import SimpleNamespace
        try:
            devices=[self.advertisement] if self.advertisement is not None else await scan(5)
            match=next((d for d in devices if d.address.lower()==self.address.lower()),None)
            self.peer=SimpleNamespace(endpoint_info=endpoint_info(match.data) if match else b'')
        except (OSError, RuntimeError):
            self.peer=SimpleNamespace(endpoint_info=b'')
        self.ble=await BleTransport.connect(self.address,timeout=self.connect_timeout,device=getattr(self.advertisement,'device',None))
        return await self._handshake()

    async def _send_raw(self,data):
        await self.ble.send_frame(data)

    async def _recv_raw(self,timeout=30):
        return await self.ble.recv_frame(timeout)

    async def close(self):
        if hasattr(self,'ble'):
            await self.ble.close()
