"""Nearby BLE GATT stream using Weave framing and Nearby socket packets.

Framing is based on Google's Apache-2.0 Nearby implementation:
https://github.com/google/nearby/tree/main/internal/platform/implementation/apple/Mediums/BLE/Sockets
and connections/implementation/mediums/ble/ble_packet.cc.
"""
from __future__ import annotations
import asyncio
import struct
from bleak import BleakClient, BleakScanner
from .discovery import SERVICE_UUID, is_quickshare_advertisement
from .protocol import build_pool, message_type

SERVICE_HASH=bytes.fromhex('fc9f5e')
MAX_MESSAGE=4*1024*1024

class BlePeerClosed(ConnectionError):
    pass

class BleTransport:
    def __init__(self, client, outgoing, incoming):
        self.client=client;self.outgoing=outgoing;self.incoming=incoming
        self.notifications=asyncio.Queue();self.send_counter=0;self.recv_counter=0
        self.packet_size=20;self._write_lock=asyncio.Lock();self._pending=bytearray()
        self.pool=build_pool()

    @classmethod
    async def connect(cls,address: str, timeout=20, device=None):
        if device is None:
            loop=asyncio.get_running_loop();found=loop.create_future()
            def discover(device,advertisement):
                if (not found.done() and device.address.lower()==address.lower()
                    and is_quickshare_advertisement(advertisement.service_data.get(SERVICE_UUID,b''))):
                    found.set_result(device)
            async with BleakScanner(detection_callback=discover):
                try:
                    device=await asyncio.wait_for(found,timeout)
                except TimeoutError as exc:
                    raise ConnectionError('BLE peer was not found; open its Quick Share receive screen') from exc
        client=BleakClient(device,timeout=timeout)
        try:
            await client.connect()
        except TimeoutError as exc:
            raise ConnectionError('BLE connection timed out; open the peer\'s Quick Share receive screen') from exc
        try:
            chars=[ch for service in client.services if service.uuid==SERVICE_UUID for ch in service.characteristics]
            outgoing=next(ch for ch in chars if 'write' in ch.properties and ch.uuid == '00000100-0004-1000-8000-001a11000101')
            incoming=next(ch for ch in chars if 'indicate' in ch.properties and ch.uuid == '00000100-0004-1000-8000-001a11000102')
            stream=cls(client,outgoing,incoming)
            await client.start_notify(incoming,lambda _,data:stream.notifications.put_nowait(bytes(data)))
            await client.write_gatt_char(outgoing,bytes.fromhex('80000100010014'),response=True)
            response=await asyncio.wait_for(stream.notifications.get(),timeout)
            if len(response)<5 or response[0]!=0x81: raise ConnectionError('invalid BLE Weave confirmation')
            version,size=struct.unpack('>HH',response[1:5])
            if version!=1 or not 20<=size<=512: raise ConnectionError('unsupported BLE Weave parameters')
            stream.packet_size=min(size,20)
            stream.send_counter=1;stream.recv_counter=1
            control=message_type(stream.pool,'location.nearby.mediums.SocketControlFrame')(type=1)
            control.introduction.service_id_hash=SERVICE_HASH;control.introduction.socket_version=2
            await stream._write_message(bytes(3)+control.SerializeToString())
            return stream
        except BaseException:
            await client.disconnect()
            raise

    async def _write_message(self,data: bytes):
        if not data or len(data)>MAX_MESSAGE: raise ValueError('invalid BLE message size')
        async with self._write_lock:
            size=self.packet_size-1
            for offset in range(0,len(data),size):
                chunk=data[offset:offset+size]
                flags=(8 if offset==0 else 0)|(4 if offset+len(chunk)==len(data) else 0)
                header=(self.send_counter<<4)|flags
                await self.client.write_gatt_char(self.outgoing,bytes([header])+chunk,response=True)
                self.send_counter=(self.send_counter+1)%8

    async def send_frame(self,data: bytes):
        if not data or len(data)>MAX_MESSAGE: raise ValueError('invalid frame size')
        await self._write_message(SERVICE_HASH+struct.pack('>I',len(data))+data)

    async def _read_message(self,timeout):
        message=bytearray();first=True
        while True:
            packet=await asyncio.wait_for(self.notifications.get(),timeout)
            if not packet: raise ConnectionError('empty BLE packet')
            header=packet[0];counter=(header>>4)&7
            if counter!=self.recv_counter: raise ConnectionError('unexpected BLE packet counter')
            self.recv_counter=(self.recv_counter+1)%8
            if header & 0x80: raise BlePeerClosed('BLE peer closed or sent an error')
            if bool(header&8)!=first: raise ValueError('invalid BLE fragmentation')
            message.extend(packet[1:]);first=False
            if len(message)>MAX_MESSAGE+7: raise ValueError('BLE message too large')
            if header&4: return bytes(message)

    async def recv_frame(self,timeout=60):
        while True:
            message=await self._read_message(timeout)
            if len(message)<3: raise ValueError('short BLE socket packet')
            prefix=message[:3]
            if prefix==bytes(3):
                control=message_type(self.pool,'location.nearby.mediums.SocketControlFrame').FromString(message[3:])
                if control.type==2: raise BlePeerClosed('BLE peer disconnected')
                continue
            if prefix!=SERVICE_HASH or len(message)<7: raise ValueError('unexpected BLE service hash')
            length=struct.unpack('>I',message[3:7])[0]
            if length!=len(message)-7 or length>MAX_MESSAGE: raise ValueError('invalid BLE frame length')
            ack=message_type(self.pool,'location.nearby.mediums.SocketControlFrame')(type=3)
            ack.packet_acknowledgement.service_id_hash=SERVICE_HASH
            ack.packet_acknowledgement.received_size=length
            await self._write_message(bytes(3)+ack.SerializeToString())
            return message[7:]

    async def close(self):
        if self.client.is_connected:
            await self.client.disconnect()
