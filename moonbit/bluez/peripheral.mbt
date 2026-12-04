///|
let app_path = "/org/openquickshare"

///|
let svc_path = "/org/openquickshare/service0"

///|
let write_path = "/org/openquickshare/service0/char0"

///|
let notify_path = "/org/openquickshare/service0/char1"

///|
let ad_path = "/org/openquickshare/advertisement"

///|
/// A single BlueZ GATT peripheral connection. Its D-Bus loop must remain active.
pub struct Peripheral {
  bus : SystemBus
  packets : PeerPackets
  advertisement : Bytes
  bluez_owner : String
  mut notifying : Bool
}

///|
pub struct PeerPackets {
  queue : @aqueue.Queue[(Bytes, Int32)]
  mut active : Bool
}

///|
fn PeerPackets::new() -> PeerPackets {
  { queue: @aqueue.Queue(kind=Blocking(1024)), active: false, }
}

///|
fn PeerPackets::push(
  self : PeerPackets,
  packet : Bytes,
  mtu : Int32,
) -> Unit raise {
  if packet.length() == 0 {
    raise BusError("invalid GATT packet length")
  }
  self.active = true
  if !self.queue.try_put((packet, mtu)) {
    raise BusError("GATT receive queue full")
  }
}

///|
fn PeerPackets::stopped(self : PeerPackets) -> Unit raise {
  if self.active {
    self.active = false
    if !self.queue.try_put((b"", 23)) {
      raise BusError("GATT receive queue full")
    }
  }
}

///|
async fn PeerPackets::read(self : PeerPackets) -> (Bytes, Int32) {
  let (packet, mtu) = self.queue.get()
  if packet.length() == 0 {
    raise BusError("BLE peer disconnected")
  }
  (packet, mtu)
}

///|
fn property_string(e : @dbus.Encoder, key : String, value : String) -> Unit {
  e.struct_with(fn(entry) {
    entry.string(key)
    entry.variant_string(value)
  })
}

///|
fn property_object(e : @dbus.Encoder, key : String, value : String) -> Unit {
  e.struct_with(fn(entry) {
    entry.string(key)
    entry.variant_object_path(value)
  })
}

///|
fn property_bool(e : @dbus.Encoder, key : String, value : Bool) -> Unit {
  e.struct_with(fn(entry) {
    entry.string(key)
    entry.variant_bool(value)
  })
}

///|
fn property_flags(e : @dbus.Encoder, flag : String) -> Unit {
  e.struct_with(fn(entry) {
    entry.string("Flags")
    entry.variant_with("as", fn(value) {
      value.array_with(4, fn(a) { a.string(flag) })
    })
  })
}

///|
fn Peripheral::properties(
  self : Peripheral,
  e : @dbus.Encoder,
  path : String,
) -> Unit {
  if path == svc_path {
    property_string(e, "UUID", service_uuid)
    property_bool(e, "Primary", true)
  } else if path == write_path || path == notify_path {
    property_string(
      e,
      "UUID",
      if path == write_path {
        write_uuid
      } else {
        indicate_uuid
      },
    )
    property_object(e, "Service", svc_path)
    property_flags(e, if path == write_path { "write" } else { "indicate" })
    if path == notify_path {
      property_bool(e, "Notifying", self.notifying)
    }
  } else if path == ad_path {
    property_string(e, "Type", "peripheral")
    property_string(e, "SecondaryChannel", "1M")
    e.struct_with(fn(entry) {
      entry.string("ServiceData")
      entry.variant_with("a{sv}", fn(value) {
        value.array_with(8, fn(services) {
          services.struct_with(fn(service) {
            service.string(service_uuid)
            service.variant_with("ay", fn(bytes) {
              bytes.array_with(1, fn(data) {
                for b in self.advertisement {
                  data.byte(b)
                }
              })
            })
          })
        })
      })
    })
  }
}

///|
fn Peripheral::managed_objects(self : Peripheral) -> Bytes {
  let encoder = @dbus.Encoder::new()
  encoder.array_with(8, fn(objects) {
    for path in [svc_path, write_path, notify_path] {
      objects.struct_with(fn(object) {
        object.string(path)
        object.array_with(8, fn(interfaces) {
          interfaces.struct_with(fn(interface) {
            interface.string(
              if path == svc_path {
                "org.bluez.GattService1"
              } else {
                "org.bluez.GattCharacteristic1"
              },
            )
            interface.array_with(8, fn(properties) {
              self.properties(properties, path)
            })
          })
        })
      })
    }
  })
  encoder.finish()
}

///|
async fn Peripheral::handle(self : Peripheral, raw : Bytes) -> Unit {
  let header = @dbus.parse_header_fields(raw)
  guard @dbus.parse_message(raw) is Some(message) else {
    raise BusError("invalid peripheral method")
  }
  if header.sender != Some(self.bluez_owner) {
    raise BusError("unexpected GATT caller")
  }
  let path = header.path.unwrap_or("")
  let interface = header.interface.unwrap_or("")
  let method_name = header.member.unwrap_or("")
  if path == app_path &&
    interface == "org.freedesktop.DBus.ObjectManager" &&
    method_name == "GetManagedObjects" {
    self.bus.reply(raw, self.managed_objects(), "a{oa{sa{sv}}}")
  } else if interface == "org.freedesktop.DBus.Properties" &&
    method_name == "GetAll" {
    let encoder = @dbus.Encoder::new()
    encoder.array_with(8, fn(properties) { self.properties(properties, path) })
    self.bus.reply(raw, encoder.finish(), "a{sv}")
  } else if path == notify_path &&
    interface == "org.bluez.GattCharacteristic1" &&
    method_name == "StartNotify" {
    self.notifying = true
    self.bus.reply(raw, b"", "")
  } else if path == notify_path &&
    interface == "org.bluez.GattCharacteristic1" &&
    method_name == "StopNotify" {
    self.notifying = false
    self.bus.reply(raw, b"", "")
    self.packets.stopped()
  } else if path == write_path &&
    interface == "org.bluez.GattCharacteristic1" &&
    method_name == "WriteValue" {
    let values = match decode_values(message.body, "aya{sv}") {
      Ok(v) => v
      Err(e) => raise BusError(e)
    }
    guard values is [ArrayValue(items), options] else {
      raise BusError("invalid GATT write")
    }
    let data : Array[Byte] = []
    for item in items {
      guard item is ByteValue(byte) else {
        raise BusError("invalid GATT packet")
      }
      data.push(byte)
    }
    if data.length() == 0 || data.length() > 512 {
      raise BusError("invalid GATT packet length")
    }
    let mtu = match dictionary_get(options, "mtu") {
      Some(VariantValue("q", NumberValue(value))) if value >= 23UL &&
        value <= 65535UL => value.to_int()
      _ => 23
    }
    self.bus.reply(raw, b"", "")
    self.packets.push(Bytes::from_array(data), mtu)
  } else if path == ad_path &&
    interface == "org.bluez.LEAdvertisement1" &&
    method_name == "Release" {
    self.bus.reply(raw, b"", "")
  } else {
    self.bus.reply(raw, b"", "")
  }
}

///|
/// Register a GATT application and a Quick Share BLE advertisement.
pub async fn Peripheral::start(advertisement : Bytes) -> Peripheral {
  let bus = SystemBus::connect()
  errdefer bus.close()
  let adapter = match find_adapter(bus.managed_objects()) {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  let owner_request = @dbus.Encoder::new()
  owner_request.string("org.bluez")
  let owner_body = bus.call(
    "org.freedesktop.DBus",
    "/org/freedesktop/DBus",
    "org.freedesktop.DBus",
    "GetNameOwner",
    owner_request.finish(),
    "s",
  )
  let owners = match decode_values(owner_body, "s") {
    Ok(v) => v
    Err(e) => raise BusError(e)
  }
  guard owners is [StringValue(bluez_owner)] else {
    raise BusError("missing BlueZ owner")
  }
  let self : Peripheral = {
    bus,
    packets: PeerPackets::new(),
    advertisement,
    bluez_owner,
    notifying: false,
  }
  let app = @dbus.Encoder::new()
  app.string(app_path)
  app.array_with(8, fn(_) { () })
  ignore(
    bus.call_serving(
      "org.bluez",
      adapter,
      "org.bluez.GattManager1",
      "RegisterApplication",
      app.finish(),
      "oa{sv}",
      raw => self.handle(raw),
    ),
  )
  let ad = @dbus.Encoder::new()
  ad.string(ad_path)
  ad.array_with(8, fn(_) { () })
  ignore(
    bus.call_serving(
      "org.bluez",
      adapter,
      "org.bluez.LEAdvertisingManager1",
      "RegisterAdvertisement",
      ad.finish(),
      "oa{sv}",
      raw => self.handle(raw),
    ),
  )
  self
}

///|
/// Service D-Bus callbacks until the owning task is cancelled.
pub async fn Peripheral::serve(self : Peripheral) -> Unit {
  for ;; {
    let raw = self.bus.read_raw()
    guard @dbus.parse_message(raw) is Some(message) else {
      raise BusError("invalid D-Bus message")
    }
    if message.msg_type == b'\x01' {
      self.handle(raw)
    }
  }
}

///|
pub async fn Peripheral::read(self : Peripheral) -> Bytes {
  let (packet, _) = self.packets.read()
  packet
}

///|
/// Emit one GATT indication through the BlueZ characteristic.
pub async fn Peripheral::write(self : Peripheral, packet : Bytes) -> Unit {
  if !self.notifying || packet.length() == 0 || packet.length() > 512 {
    raise BusError("BLE indications unavailable")
  }
  let encoder = @dbus.Encoder::new()
  encoder.string("org.bluez.GattCharacteristic1")
  encoder.array_with(8, fn(properties) {
    properties.struct_with(fn(entry) {
      entry.string("Value")
      entry.variant_with("ay", fn(value) {
        value.array_with(1, fn(data) {
          for b in packet {
            data.byte(b)
          }
        })
      })
    })
  })
  encoder.array_with(4, fn(_) { () })
  self.bus.emit(
    notify_path,
    "org.freedesktop.DBus.Properties",
    "PropertiesChanged",
    encoder.finish(),
    "sa{sv}as",
  )
  @async.sleep(30)
}

///|
pub fn Peripheral::close(self : Peripheral) -> Unit {
  self.packets.queue.close()
  self.bus.close()
}
