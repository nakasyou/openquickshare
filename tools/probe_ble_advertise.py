import asyncio,os,struct
from dbus_next.service import ServiceInterface,dbus_property,method
from dbus_next import Variant
from dbus_next.constants import PropertyAccess
from bless import BlessServer,GATTCharacteristicProperties as P,GATTAttributePermissions as A
from openquickshare.discovery import SERVICE_UUID
from openquickshare.ble_transport import SERVICE_HASH

class Advertisement(ServiceInterface):
 def __init__(self,data):super().__init__('org.bluez.LEAdvertisement1');self.data=data
 @dbus_property(access=PropertyAccess.READ)
 def Type(self)->'s':return 'peripheral'
 @dbus_property(access=PropertyAccess.READ)
 def ServiceData(self)->'a{sv}':return {SERVICE_UUID:Variant('ay',self.data)}
 @dbus_property(access=PropertyAccess.READ)
 def SecondaryChannel(self)->'s':return '1M'
 @method()
 def Release(self):pass

async def main():
 name=b'OpenQuickShare';info=b'\x22'+os.urandom(16)+bytes([len(name)])+name
 data=b'\x23'+SERVICE_HASH+b'TEST'+bytes([len(info)])+info
 payload=b'\x48'+SERVICE_HASH+struct.pack('>I',len(data))+data+os.urandom(2)
 s=BlessServer('OpenQuickShare');await s.add_new_service(SERVICE_UUID)
 await s.add_new_characteristic(SERVICE_UUID,'00000100-0004-1000-8000-001a11000101',P.write,None,A.writeable)
 await s.add_new_characteristic(SERVICE_UUID,'00000100-0004-1000-8000-001a11000102',P.indicate,None,A.readable)
 s.bus.export(s.app.path,s.app);await s.app.register(s.adapter)
 path='/org/openquickshare/advertisement';adv=Advertisement(payload);s.bus.export(path,adv)
 iface=s.adapter.get_interface('org.bluez.LEAdvertisingManager1')
 try:
  await iface.call_register_advertisement(path,{});print('Advertising started:',len(payload),'bytes',flush=True)
  await asyncio.sleep(15)
  await iface.call_unregister_advertisement(path)
 finally:
  s.bus.unexport(path);await s.app.unregister(s.adapter);s.bus.unexport(s.app.path,s.app);s.bus.disconnect()
asyncio.run(main())
