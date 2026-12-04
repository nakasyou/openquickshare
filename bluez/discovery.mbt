///|
/// A Nearby BLE advertisement returned by the BlueZ device manager.
pub(all) struct BlePeer {
  path : String
  address : String
  name : String
  rssi : Int32?
  service_data : Bytes
  endpoint_info : Bytes
}

///|
fn dictionary_get(value : Value, key : String) -> Value? {
  guard value is ArrayValue(entries) else { return None }
  for entry in entries {
    if entry is StructValue([StringValue(name), item]) && name == key {
      return Some(item)
    }
  }
  None
}

///|
fn unvariant(value : Value?) -> Value? {
  match value {
    Some(VariantValue(_, inner)) => Some(inner)
    _ => None
  }
}

///|
fn dictionary_property(value : Value, key : String) -> Value? {
  unvariant(dictionary_get(value, key))
}

///|
fn byte_array(value : Value?) -> Bytes? {
  guard value is Some(ArrayValue(items)) else { return None }
  let out : Array[Byte] = []
  for item in items {
    guard item is ByteValue(byte) else { return None }
    out.push(byte)
  }
  Some(Bytes::from_array(out))
}

///|
/// Extract Nearby FEF3 service data from GetManagedObjects replies.
pub fn parse_managed_peers(body : Bytes) -> Result[Array[BlePeer], String] {
  let values = match decode_values(body, "a{oa{sa{sv}}}") {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard values is [ArrayValue(objects)] else {
    return Err("invalid BlueZ object list")
  }
  let peers : Array[BlePeer] = []
  for object in objects {
    guard object is StructValue([StringValue(path), interfaces]) else {
      continue
    }
    guard dictionary_get(interfaces, "org.bluez.Device1") is Some(properties) else {
      continue
    }
    guard dictionary_property(properties, "Address")
      is Some(StringValue(address)) else {
      continue
    }
    guard dictionary_property(properties, "ServiceData") is Some(data) else {
      continue
    }
    let service = byte_array(
      unvariant(dictionary_get(data, "0000fef3-0000-1000-8000-00805f9b34fb")),
    )
    guard service is Some(service_data) else { continue }
    guard @core.ble_endpoint_info(service_data) is Some(endpoint_info) else {
      continue
    }
    let name = match dictionary_property(properties, "Name") {
      Some(StringValue(v)) => v
      _ => ""
    }
    let rssi = match dictionary_property(properties, "RSSI") {
      Some(NumberValue(v)) => {
        let n = v.to_int()
        Some(if n >= 32768 { n - 65536 } else { n })
      }
      _ => None
    }
    peers.push({ path, address, name, rssi, service_data, endpoint_info, })
  }
  Ok(peers)
}

///|
/// Select an adapter by its ObjectManager interface instead of assuming hci0.
pub fn find_adapter(body : Bytes) -> Result[String, String] {
  let values = match decode_values(body, "a{oa{sa{sv}}}") {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard values is [ArrayValue(objects)] else {
    return Err("invalid BlueZ object list")
  }
  for object in objects {
    if object is StructValue([StringValue(path), interfaces]) &&
      dictionary_get(interfaces, "org.bluez.Adapter1") is Some(_) {
      return Ok(path)
    }
  }
  Err("no Bluetooth adapter found")
}

///|
async fn SystemBus::managed_objects(self : SystemBus) -> Bytes {
  self.call(
    "org.bluez", "/", "org.freedesktop.DBus.ObjectManager", "GetManagedObjects",
    b"", "",
  )
}

///|
/// Scan BLE using BlueZ, returning matching advertisements collected during duration.
pub async fn scan_ble(
  duration_ms : Int32,
  log~ : (String) -> Unit = _ => (),
  on_peer~ : (BlePeer) -> Unit = _ => (),
  stop_when~ : (BlePeer) -> Bool = _ => false,
) -> Array[BlePeer] {
  scan_ble_before_stop(duration_ms, log, on_peer, stop_when, _ => ())
}

///|
async fn scan_ble_before_stop(
  duration_ms : Int32,
  log : (String) -> Unit,
  on_peer : (BlePeer) -> Unit,
  stop_when : (BlePeer) -> Bool,
  before_stop : async (Array[BlePeer]) -> Unit,
) -> Array[BlePeer] {
  if duration_ms < 1 || duration_ms > 120000 {
    raise BusError("invalid BLE scan duration")
  }
  log(
    "Starting BLE discovery: duration=\{duration_ms}ms, transport=le, duplicate_data=true",
  )
  let bus = SystemBus::connect()
  defer bus.close()
  log("Connected to D-Bus system bus")
  let adapter = match find_adapter(bus.managed_objects()) {
    Ok(v) => v
    Err(e) => {
      log("Bluetooth adapter lookup failed: \{e}")
      raise BusError(e)
    }
  }
  log("Using Bluetooth adapter: \{adapter}")
  let filter = @dbus.Encoder::new()
  filter.array_with(8, fn(entries) {
    entries.struct_with(fn(entry) {
      entry.string("Transport")
      entry.variant_string("le")
    })
    entries.struct_with(fn(entry) {
      entry.string("DuplicateData")
      entry.variant_bool(true)
    })
  })
  log("Setting discovery filter: Transport=le, DuplicateData=true")
  ignore(
    bus.call(
      "org.bluez",
      adapter,
      "org.bluez.Adapter1",
      "SetDiscoveryFilter",
      filter.finish(),
      "a{sv}",
    ),
  )
  ignore(
    bus.call(
      "org.bluez", adapter, "org.bluez.Adapter1", "StartDiscovery", b"", "",
    ),
  )
  log("Started BlueZ discovery on \{adapter}")
  errdefer @async.protect_from_cancel(() => {
    ignore(
      bus.call(
        "org.bluez", adapter, "org.bluez.Adapter1", "StopDiscovery", b"", "",
      ),
    ) catch {
      _ => ()
    }
  })
  let result : Array[BlePeer] = []
  let mut elapsed = 0
  let mut target_found = false
  while elapsed < duration_ms {
    let delay = if duration_ms - elapsed < 500 {
      duration_ms - elapsed
    } else {
      500
    }
    @async.sleep(delay)
    elapsed += delay
    let current = match parse_managed_peers(bus.managed_objects()) {
      Ok(v) => v
      Err(e) => {
        log("Failed to parse BlueZ managed objects: \{e}")
        raise BusError(e)
      }
    }
    log(
      "Polled BlueZ at \{elapsed}ms: \{current.length()} advertisement(s), \{result.length()} tracked",
    )
    for peer in current {
      let mut found = -1
      for i = 0; i < result.length(); i = i + 1 {
        if result[i].path == peer.path {
          found = i
        }
      }
      let rssi = match peer.rssi {
        Some(value) => "\{value}"
        None => "unknown"
      }
      if found < 0 {
        log(
          "Discovered device: address=\{peer.address}, name=\{peer.name}, rssi=\{rssi}, service_data=\{peer.service_data.length()} bytes",
        )
        result.push(peer)
        on_peer(peer)
      } else if peer.service_data.length() >=
        result[found].service_data.length() {
        log(
          "Updated device: address=\{peer.address}, rssi=\{rssi}, service_data=\{peer.service_data.length()} bytes (was \{result[found].service_data.length()} bytes)",
        )
        let changed = peer.name != result[found].name ||
          peer.address != result[found].address ||
          peer.endpoint_info != result[found].endpoint_info
        result[found] = peer
        if changed {
          on_peer(peer)
        }
      }
      if stop_when(peer) {
        target_found = true
      }
    }
    if target_found {
      log("Selected receiver found; ending scan early")
      break
    }
  }
  before_stop(result)
  ignore(
    bus.call(
      "org.bluez", adapter, "org.bluez.Adapter1", "StopDiscovery", b"", "",
    ),
  )
  log("Stopped BlueZ discovery")
  log("BLE discovery complete: \{result.length()} unique device(s)")
  result
}
