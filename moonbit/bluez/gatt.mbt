///|
let service_uuid = "0000fef3-0000-1000-8000-00805f9b34fb"

///|
let write_uuid = "00000100-0004-1000-8000-001a11000101"

///|
let indicate_uuid = "00000100-0004-1000-8000-001a11000102"

///|
/// Paths of the resolved Quick Share GATT characteristics.
pub(all) struct GattPaths {
  write_path : String
  indicate_path : String
  mtu : Int32
}

///|
fn gatt_device_ready(objects : Array[Value], device_path : String) -> Bool {
  for object in objects {
    guard object is StructValue([StringValue(path), interfaces]) &&
      path == device_path else {
      continue
    }
    guard dictionary_get(interfaces, "org.bluez.Device1") is Some(properties) else {
      continue
    }
    return dictionary_property(properties, "Connected") is Some(BoolValue(true)) &&
      dictionary_property(properties, "ServicesResolved")
      is Some(BoolValue(true))
  }
  false
}

///|
pub fn parse_gatt_paths(
  body : Bytes,
  device_path : String,
) -> Result[GattPaths?, String] {
  let values = match decode_values(body, "a{oa{sa{sv}}}") {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard values is [ArrayValue(objects)] else {
    return Err("invalid BlueZ object list")
  }
  if !gatt_device_ready(objects, device_path) {
    return Ok(None)
  }
  let mut service_path = ""
  for object in objects {
    guard object is StructValue([StringValue(path), interfaces]) else {
      continue
    }
    guard dictionary_get(interfaces, "org.bluez.GattService1")
      is Some(properties) else {
      continue
    }
    if dictionary_property(properties, "UUID") is Some(StringValue(uuid)) &&
      uuid == service_uuid &&
      dictionary_property(properties, "Device") is Some(StringValue(device)) &&
      device == device_path {
      service_path = path
    }
  }
  if service_path == "" {
    return Ok(None)
  }
  let mut write_path = ""
  let mut indicate_path = ""
  let mut mtu = 23
  for object in objects {
    guard object is StructValue([StringValue(path), interfaces]) else {
      continue
    }
    guard dictionary_get(interfaces, "org.bluez.GattCharacteristic1")
      is Some(properties) else {
      continue
    }
    guard dictionary_property(properties, "Service")
      is Some(StringValue(parent)) &&
      parent == service_path else {
      continue
    }
    guard dictionary_property(properties, "UUID") is Some(StringValue(uuid)) else {
      continue
    }
    if uuid == write_uuid {
      write_path = path
      match dictionary_property(properties, "MTU") {
        Some(NumberValue(value)) if value >= 23UL && value <= 65535UL =>
          mtu = value.to_int()
        _ => ()
      }
    }
    if uuid == indicate_uuid {
      indicate_path = path
    }
  }
  if write_path == "" || indicate_path == "" {
    Ok(None)
  } else {
    Ok(Some({ write_path, indicate_path, mtu, }))
  }
}

///|
/// An active BlueZ GATT link. Operations on it must be serialized.
pub struct Gatt {
  bus : SystemBus
  signals : SystemBus
  device_path : String
  paths : GattPaths
}

///|
/// Connect to a discovered device and subscribe to the Nearby indication characteristic.
pub async fn Gatt::connect(peer : BlePeer) -> Gatt {
  let bus = SystemBus::connect()
  errdefer bus.close()
  let signals = SystemBus::connect()
  errdefer signals.close()
  let match_rule = @dbus.Encoder::new()
  match_rule.string(
    "type='signal',sender='org.bluez',interface='org.freedesktop.DBus.Properties',member='PropertiesChanged'",
  )
  ignore(
    signals.call(
      "org.freedesktop.DBus",
      "/org/freedesktop/DBus",
      "org.freedesktop.DBus",
      "AddMatch",
      match_rule.finish(),
      "s",
    ),
  )
  ignore(
    bus.call("org.bluez", peer.path, "org.bluez.Device1", "Connect", b"", ""),
  )
  errdefer @async.protect_from_cancel(() => {
    ignore(
      bus.call(
        "org.bluez",
        peer.path,
        "org.bluez.Device1",
        "Disconnect",
        b"",
        "",
      ),
    ) catch {
      _ => ()
    }
  })
  let paths = @async.with_timeout(15000, () => {
    for ;; {
      let body = bus.managed_objects()
      match parse_gatt_paths(body, peer.path) {
        Ok(Some(found)) => return found
        Ok(None) => @async.sleep(250)
        Err(e) => raise BusError(e)
      }
    }
    abort("unreachable")
  })
  ignore(
    bus.call(
      "org.bluez",
      paths.indicate_path,
      "org.bluez.GattCharacteristic1",
      "StartNotify",
      b"",
      "",
    ),
  )
  // BlueZ can omit MTU from GetManagedObjects; request it after notifications
  // have been enabled, when ATT MTU negotiation is complete.
  let query = @dbus.Encoder::new()
  query.string("org.bluez.GattCharacteristic1")
  query.string("MTU")
  let mtu = try {
    let body = bus.call(
      "org.bluez",
      paths.write_path,
      "org.freedesktop.DBus.Properties",
      "Get",
      query.finish(),
      "ss",
    )
    match decode_values(body, "v") {
      Ok([VariantValue(_, NumberValue(value))]) if value >= 23UL &&
        value <= 65535UL => value.to_int()
      _ => paths.mtu
    }
  } catch {
    err if @async.is_cancellation_error(err) => raise err
    _ => paths.mtu
  }
  { bus, signals, device_path: peer.path, paths: { ..paths, mtu, }, }
}

///|
/// ATT MTU includes three bytes of write-request overhead; Weave caps at 512.
pub fn Gatt::max_packet_size(self : Gatt) -> Int32 {
  (self.paths.mtu - 3).max(20).min(512)
}

///|
/// Write one GATT packet with a reliable ATT write request.
pub async fn Gatt::write(self : Gatt, packet : Bytes) -> Unit {
  if packet.length() == 0 || packet.length() > 512 {
    raise BusError("invalid GATT packet length")
  }
  let encoder = @dbus.Encoder::new()
  encoder.array_with(1, fn(bytes) {
    for b in packet {
      bytes.byte(b)
    }
  })
  encoder.array_with(8, fn(options) {
    options.struct_with(fn(option) {
      option.string("type")
      option.variant_string("request")
    })
  })
  ignore(
    self.bus.call(
      "org.bluez",
      self.paths.write_path,
      "org.bluez.GattCharacteristic1",
      "WriteValue",
      encoder.finish(),
      "aya{sv}",
    ),
  )
}

///|
/// Wait for the next indication from the Nearby characteristic.
pub async fn Gatt::read(self : Gatt) -> Bytes {
  for ;; {
    let raw = self.signals.next_signal()
    let header = @dbus.parse_header_fields(raw)
    if header.path != Some(self.paths.indicate_path) ||
      header.interface != Some("org.freedesktop.DBus.Properties") ||
      header.member != Some("PropertiesChanged") {
      continue
    }
    guard @dbus.parse_message(raw) is Some(message) else {
      raise BusError("invalid BlueZ signal")
    }
    let values = match decode_values(message.body, "sa{sv}as") {
      Ok(v) => v
      Err(e) => raise BusError(e)
    }
    guard values is [StringValue(interface), properties, _] &&
      interface == "org.bluez.GattCharacteristic1" else {
      continue
    }
    if byte_array(dictionary_property(properties, "Value")) is Some(packet) {
      return packet
    }
  }
  abort("unreachable")
}

///|
/// Release notification subscription and disconnect; always close the bus.
pub async fn Gatt::close(self : Gatt) -> Unit {
  defer self.bus.close()
  defer self.signals.close()
  ignore(
    self.bus.call(
      "org.bluez",
      self.paths.indicate_path,
      "org.bluez.GattCharacteristic1",
      "StopNotify",
      b"",
      "",
    ),
  ) catch {
    _ => ()
  }
  ignore(
    self.bus.call(
      "org.bluez",
      self.device_path,
      "org.bluez.Device1",
      "Disconnect",
      b"",
      "",
    ),
  ) catch {
    _ => ()
  }
}

///|
/// Keep discovery active until the GATT link is subscribed. BlueZ can remove
/// temporary device objects when the last discovery session stops.
pub async fn Gatt::discover_and_connect(
  address : String,
  log~ : (String) -> Unit = _ => (),
) -> (Gatt, BlePeer) {
  let mut connected : (Gatt, BlePeer)? = None
  errdefer (if connected is Some((gatt, _)) {
    @async.protect_from_cancel(() => gatt.close())
  })
  ignore(
    scan_ble_before_stop(8000, log, _ => (), peer => peer.address == address, peers => {
      for peer in peers {
        if peer.address == address {
          log("Connecting to GATT at \{peer.address}")
          let result = @async.with_timeout_opt(20000, () => Gatt::connect(peer))
          guard result is Some(gatt) else {
            raise BusError("GATT connection to \{address} timed out")
          }
          connected = Some((gatt, peer))
          return
        }
      }
    }),
  )
  guard connected is Some(result) else {
    raise BusError("BLE receiver \{address} not found")
  }
  result
}
