"""Experimental LAN receive service with explicit user confirmation."""
from __future__ import annotations
import asyncio
import base64
import os
import secrets
import socket
import sys
from pathlib import Path
import ifaddr
from zeroconf.asyncio import AsyncServiceInfo, AsyncZeroconf
from .lan import SERVICE_TYPE
from .secure_channel import directional_keys
from .transfer import Sender
from .ukey2 import Responder
from .pin import confirmation_pin


def _b64(value: bytes) -> str:
    return base64.urlsafe_b64encode(value).decode().rstrip('=')


def _addresses():
    result=[]
    for adapter in ifaddr.get_adapters():
        # Advertise LAN hardware, not VPN, container or loopback interfaces.
        if not Path('/sys/class/net', adapter.nice_name, 'device').exists():
            continue
        for ip in adapter.ips:
            if isinstance(ip.ip,str) and not ip.ip.startswith(('127.','169.254.')):
                result.append(socket.inet_aton(ip.ip))
    if not result: raise RuntimeError('no non-loopback IPv4 address found')
    return result


class Receiver(Sender):
    def __init__(self, reader, writer, directory):
        super().__init__(None);self.reader=reader;self.writer=writer;self.directory=directory

    async def connect_incoming(self):
        request=self.Frame.FromString(await self._recv_raw(15))
        if request.v1.type!=1: raise ValueError('expected connection request')
        connection=request.v1.connection_request
        raw=connection.endpoint_info
        self.remote_endpoint_info=raw
        self.remote_name=connection.endpoint_id
        if len(raw)>18 and len(raw)>=18+raw[17]:
            self.remote_name=raw[18:18+raw[17]].decode('utf-8',errors='replace')
        elif connection.endpoint_name and connection.endpoint_name.isprintable():
            self.remote_name=connection.endpoint_name
        ukey=Responder();client_init=await self._recv_raw(15)
        await self._send_raw(ukey.start(client_init));result=ukey.finish(await self._recv_raw(15))
        response=self.Frame(version=1);response.v1.type=2
        response.v1.connection_response.response=1;response.v1.connection_response.status=0
        response.v1.connection_response.os_info.type=100
        await self._send_raw(response.SerializeToString())
        peer=self.Frame.FromString(await self._recv_raw(15))
        if peer.v1.type!=2 or peer.v1.connection_response.response!=1: raise ConnectionError('peer rejected connection')
        client,server=directional_keys(result.shared_secret,client_init,ukey.server_init)
        self.tx_key,self.rx_key=server,client
        self.auth_secret=result.auth_secret
        print(f"Confirmation PIN: {confirmation_pin(result.auth_secret)}",flush=True)
        return result.auth_secret

    async def receive_file(self):
        paired=self.Share(version=1);paired.v1.type=3
        from .private_identity import paired_message, verified_self_peer
        paired_message(paired.v1.paired_key_encryption,self.auth_secret,2,self.remote_endpoint_info)
        await self.send_share(paired)
        remote=await self.receive_share()
        if remote.v1.type!=3: raise ValueError('expected paired-key message')
        from .certificates import verify_cached_peer
        self.self_share=verified_self_peer(remote.v1.paired_key_encryption,self.auth_secret,1)
        if self.self_share:
            print('Verified same-account device.',flush=True)
        elif verify_cached_peer(remote.v1.paired_key_encryption,self.auth_secret,1):
            print('Peer signature verified against a Google-synchronized certificate.',flush=True)
        else:
            print('Peer certificate not verified; compare the confirmation PIN.',flush=True)
        result=self.Share(version=1);result.v1.type=4
        result.v1.paired_key_result.status=1 if self.self_share else 3;result.v1.paired_key_result.os_type=4
        await self.send_share(result)
        remote=await self.receive_share()
        if remote.v1.type!=4: raise ValueError('expected paired-key result')
        self.self_share = self.self_share and remote.v1.paired_key_result.status == 1
        intro=await self.receive_share()
        if intro.v1.type!=1: raise ValueError(f'expected introduction, got share frame type {intro.v1.type}')
        files=list(intro.v1.introduction.file_metadata)
        texts=list(intro.v1.introduction.text_metadata)
        if not files and not texts: raise ValueError('empty transfer')
        entries={}; names=set()
        for entry,is_text in [(item,False) for item in files]+[(item,True) for item in texts]:
            if entry.size<0: raise ValueError('invalid file size')
            name='received-text.txt' if is_text else Path(entry.name).name
            if not is_text and (name!=entry.name or name in ('','.','..')): raise ValueError('unsafe file name')
            if name in names or entry.payload_id in entries: raise ValueError('duplicate file name or payload ID')
            names.add(name); entries[entry.payload_id]=[entry,is_text,self.directory/name,0,None]
        self.directory.mkdir(parents=True,exist_ok=True)
        for _,_,target,_,_ in entries.values():
            if target.exists(): raise FileExistsError(f'{target} already exists')
        print(f'Incoming {len(entries)} item(s), from {self.remote_name}: '+', '.join(names),flush=True)
        answer='yes' if self.self_share else await asyncio.to_thread(input,'Accept? [y/N] ')
        if self.self_share: print('Automatically accepting verified same-account transfer.',flush=True)
        response=self.Share(version=1);response.v1.type=2
        if answer.strip().lower() not in ('y','yes'):
            response.v1.connection_response.status=2
            await self.send_share(response)
            raise ConnectionError('transfer declined')
        response.v1.connection_response.status=1
        await self.send_share(response)
        completed=[]
        try:
            while entries:
                frame=await self._recv_frame(120)
                if frame.v1.type==5:
                    if not frame.v1.keep_alive.ack:
                        ack=self.Frame(version=1);ack.v1.type=5;ack.v1.keep_alive.ack=True
                        ack.v1.keep_alive.seq_num=frame.v1.keep_alive.seq_num;await self._send_frame(ack)
                    continue
                if frame.v1.type!=3: continue
                p=frame.v1.payload_transfer
                if p.packet_type!=1 or p.payload_header.id not in entries: continue
                entry,is_text,target,offset,out=entries[p.payload_header.id]
                if p.payload_header.type!=(1 if is_text else 2) or p.payload_header.total_size!=entry.size or p.payload_chunk.offset!=offset:
                    raise ValueError('invalid incoming file payload')
                data=p.payload_chunk.body
                if offset+len(data)>entry.size: raise ValueError('incoming file exceeds declared size')
                if out is None: out=target.open('xb');entries[p.payload_header.id][4]=out
                out.write(data);offset+=len(data);entries[p.payload_header.id][3]=offset
                if p.payload_chunk.flags & 1:
                    if offset!=entry.size: raise ValueError('incoming file incomplete')
                    out.close();completed.append(target);del entries[p.payload_header.id]
                    print(f'Received: {target}',flush=True)
        except BaseException:
            for _,_,target,_,out in entries.values():
                if out is not None: out.close();target.unlink(missing_ok=True)
            raise
        return completed[0] if len(completed)==1 else completed



async def serve(directory: Path, name='OpenQuickShare', advertise_ip=None, port=9301, once=False):
    encoded=name.encode('utf-8')
    if not 1<=len(encoded)<=32: raise ValueError('name must be 1–32 UTF-8 bytes')
    endpoint=''.join(secrets.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(4))
    from .private_identity import local_endpoint_info
    endpoint_info=local_endpoint_info(name)
    label=_b64(b'\x23'+endpoint.encode()+bytes.fromhex('fc9f5e')+b'\x00\x00')
    done=asyncio.get_running_loop().create_future()
    active=False
    async def connected(reader,writer):
        nonlocal active
        if active or done.done():
            writer.close()
            await writer.wait_closed()
            return
        active=True
        receiver=Receiver(reader,writer,directory)
        try:
            await receiver.connect_incoming();path=await receiver.receive_file()
            if once and not done.done(): done.set_result(path)
        except Exception as exc:
            if once and not done.done(): done.set_exception(exc)
            else: print(f'Transfer failed: {exc}',file=sys.stderr,flush=True)
        finally:
            await receiver.close()
            active=False
    server=await asyncio.start_server(connected,'0.0.0.0',port)
    port=server.sockets[0].getsockname()[1]
    info=AsyncServiceInfo(SERVICE_TYPE,label+'.'+SERVICE_TYPE,addresses=[socket.inet_aton(advertise_ip)] if advertise_ip else _addresses(),port=port,
                          properties={b'n':_b64(endpoint_info).encode()},server='openquickshare.local.')
    async with AsyncZeroconf() as zc:
        await zc.async_register_service(info)
        print(f'Listening as {name} ({endpoint}), port {port}; compare PINs unless the peer is verified.',flush=True)
        try: await done
        finally:
            await zc.async_unregister_service(info)
            server.close();await server.wait_closed()
