import asyncio, os, secrets, struct
from bleak import BleakScanner,BleakClient
from openquickshare.discovery import SERVICE_UUID,is_quickshare_advertisement
from openquickshare.protocol import build_pool,message_type
from openquickshare.ukey2 import Initiator

async def main():
 f=asyncio.get_running_loop().create_future();q=asyncio.Queue()
 def seen(d,a):
  if not f.done() and is_quickshare_advertisement(a.service_data.get(SERVICE_UUID,b'')):f.set_result(d)
 async with BleakScanner(detection_callback=seen):d=await asyncio.wait_for(f,15)
 async with BleakClient(d,timeout=10) as c:
  chars=[x for s in c.services if s.uuid==SERVICE_UUID for x in s.characteristics]
  incoming=next(x for x in chars if 'indicate' in x.properties);outgoing=next(x for x in chars if 'write' in x.properties)
  await c.start_notify(incoming,lambda _,v:q.put_nowait(bytes(v)))
  await c.write_gatt_char(outgoing,bytes.fromhex('80000100010014'),response=True)
  print('confirm', (await asyncio.wait_for(q.get(),5)).hex(),flush=True)
  p=message_type(build_pool(),'location.nearby.mediums.SocketControlFrame')(type=1)
  p.introduction.service_id_hash=bytes.fromhex('fc9f5e');p.introduction.socket_version=2
  await c.write_gatt_char(outgoing,b'\x1c'+bytes(3)+p.SerializeToString(),response=True)
  frame=message_type(build_pool(),'location.nearby.connections.OfflineFrame')(version=1);frame.v1.type=1
  name=b'OpenQuickShare';req=frame.v1.connection_request
  req.endpoint_id='PY01';req.endpoint_name=name.decode();req.endpoint_info=b'\x22'+os.urandom(16)+bytes([len(name)])+name;req.nonce=secrets.randbelow(2**31);req.mediums.append(4)
  ukey=Initiator()
  counter=2
  for data in (frame.SerializeToString(),ukey.start()):
   wire=bytes.fromhex('fc9f5e')+struct.pack('>I',len(data))+data
   for offset in range(0,len(wire),19):
    chunk=wire[offset:offset+19]
    flags=(8 if offset==0 else 0)|(4 if offset+len(chunk)==len(wire) else 0)
    await c.write_gatt_char(outgoing,bytes([(counter<<4)|flags])+chunk,response=True)
    counter=(counter+1)%8
  try:
   while True:print('packet', (await asyncio.wait_for(q.get(),10)).hex(),flush=True)
  except TimeoutError:print('timed out',flush=True)
asyncio.run(main())
