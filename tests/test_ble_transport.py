import asyncio
import unittest
from openquickshare.ble_transport import BleTransport,SERVICE_HASH

class FakeClient:
    is_connected=True
    def __init__(self):self.writes=[]
    async def write_gatt_char(self,char,data,response):self.writes.append(bytes(data))
    async def disconnect(self):self.is_connected=False

class BleTests(unittest.IsolatedAsyncioTestCase):
    async def test_fragmentation_and_counter_wrap(self):
        fake=FakeClient();ble=BleTransport(fake,'write','read');ble.send_counter=6
        data=bytes(range(60));await ble._write_message(data)
        self.assertEqual([p[0] for p in fake.writes],[0x68,0x70,0x00,0x14])
        self.assertEqual(b''.join(p[1:] for p in fake.writes),data)
        self.assertEqual(ble.send_counter,2)

    async def test_reassembly_and_ack(self):
        fake=FakeClient();ble=BleTransport(fake,'write','read');ble.recv_counter=1
        data=SERVICE_HASH+b'\x00\x00\x00\x03abc'
        ble.notifications.put_nowait(b'\x18'+data[:5]);ble.notifications.put_nowait(b'\x24'+data[5:])
        self.assertEqual(await ble.recv_frame(),b'abc')
        self.assertEqual(ble.recv_counter,3)
        self.assertTrue(fake.writes[0][1:].startswith(bytes(3)))

    async def test_reject_bad_counter(self):
        ble=BleTransport(FakeClient(),'write','read');ble.recv_counter=1
        ble.notifications.put_nowait(b'\x2cwrong')
        with self.assertRaises(ConnectionError):await ble.recv_frame()
