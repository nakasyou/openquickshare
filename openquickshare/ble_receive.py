"""Experimental BlueZ GATT peripheral for receiving Nearby over BLE."""
import asyncio
import os
import secrets
import struct
from pathlib import Path
from bless import BlessServer, GATTCharacteristicProperties as Properties, GATTAttributePermissions as Permissions
from dbus_next import Variant
from dbus_next.constants import PropertyAccess
from dbus_next.service import ServiceInterface, dbus_property, method
from .ble_transport import BleTransport, SERVICE_HASH
from .discovery import SERVICE_UUID
from .receive import Receiver

WRITE_UUID='00000100-0004-1000-8000-001a11000101'
INDICATE_UUID='00000100-0004-1000-8000-001a11000102'

class Advertisement(ServiceInterface):
    def __init__(self,data):
        self.data=data
        super().__init__('org.bluez.LEAdvertisement1')
    @dbus_property(access=PropertyAccess.READ)
    def Type(self)->'s':return 'peripheral'
    @dbus_property(access=PropertyAccess.READ)
    def ServiceData(self)->'a{sv}':return {SERVICE_UUID:Variant('ay',self.data)}
    @dbus_property(access=PropertyAccess.READ)
    def SecondaryChannel(self)->'s':return '1M'
    @method()
    def Release(self):pass

class GattWriter:
    def __init__(self,server):self.server=server;self.is_connected=True
    async def write_gatt_char(self,characteristic,data,response=True):
        char=self.server.get_characteristic(INDICATE_UUID)
        char.value=bytearray(data)
        if not self.server.update_value(SERVICE_UUID,INDICATE_UUID):
            raise ConnectionError('failed to send BLE indication')
        await asyncio.sleep(0.03)
    async def disconnect(self):self.is_connected=False

class BleReceiver(Receiver):
    def __init__(self,stream,directory):
        super().__init__(None,None,directory);self.ble=stream
    async def _send_raw(self,data):await self.ble.send_frame(data)
    async def _recv_raw(self,timeout=30):return await self.ble.recv_frame(timeout)
    async def close(self):pass

def build_advertisement(name, endpoint):
    encoded=name.encode('utf-8')
    if not 1<=len(encoded)<=32:raise ValueError('name must be 1–32 UTF-8 bytes')
    if len(endpoint.encode('ascii')) != 4:raise ValueError('endpoint must be four ASCII bytes')
    from .private_identity import local_endpoint_info
    endpoint_info=local_endpoint_info(name)
    data=b'\x23'+SERVICE_HASH+endpoint.encode()+bytes([len(endpoint_info)])+endpoint_info+bytes(8)
    return b'\x48'+SERVICE_HASH+struct.pack('>I',len(data))+data+os.urandom(2)

async def serve_ble(directory: Path, name='OpenQuickShare'):
    endpoint=''.join(secrets.choice('ABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789') for _ in range(4))
    advertised=build_advertisement(name, endpoint)
    server=BlessServer('OpenQuickShare')
    await server.add_new_service(SERVICE_UUID)
    await server.add_new_characteristic(SERVICE_UUID,WRITE_UUID,Properties.write,None,Permissions.writeable)
    await server.add_new_characteristic(SERVICE_UUID,INDICATE_UUID,Properties.indicate,None,Permissions.readable)
    writer=GattWriter(server);stream=BleTransport(writer,INDICATE_UUID,WRITE_UUID)
    done=asyncio.get_running_loop().create_future();started=False
    async def session():
        receiver=BleReceiver(stream,directory)
        try:
            intro=await stream._read_message(30)
            if not intro.startswith(bytes(3)):raise ValueError('expected BLE introduction')
            await receiver.connect_incoming()
            path=await receiver.receive_file()
            if not done.done():done.set_result(path)
        except Exception as exc:
            if not done.done():done.set_exception(exc)
    def on_write(characteristic,value,**kwargs):
        nonlocal started
        packet=bytes(value)
        if not started:
            if len(packet)<7 or packet[0]!=0x80:
                if not done.done():done.set_exception(ValueError('invalid BLE connection request'))
                return
            min_version,max_version,max_size=struct.unpack('>HHH',packet[1:7])
            if not min_version<=1<=max_version:
                if not done.done():done.set_exception(ValueError('unsupported BLE version'))
                return
            started=True
            stream.send_counter=1;stream.recv_counter=1;stream.packet_size=min(max_size or 20,20)
            async def confirm():
                await writer.write_gatt_char(INDICATE_UUID,bytes.fromhex('8100010014'))
                await session()
            asyncio.create_task(confirm())
        else:
            stream.notifications.put_nowait(packet)
    server.write_request_func=on_write
    server.bus.export(server.app.path,server.app)
    registered=False;advertising=False
    path='/org/openquickshare/advertisement'
    try:
        await server.app.register(server.adapter);registered=True
        server.bus.export(path,Advertisement(advertised))
        iface=server.adapter.get_interface('org.bluez.LEAdvertisingManager1')
        await iface.call_register_advertisement(path,{});advertising=True
        print(f'BLE listening as {name} ({endpoint}); compare PINs before accepting.',flush=True)
        return await done
    finally:
        if advertising:await iface.call_unregister_advertisement(path)
        server.bus.unexport(path)
        if registered:await server.app.unregister(server.adapter)
        server.bus.unexport(server.app.path,server.app)
        server.bus.disconnect()
