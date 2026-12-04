///|
extern "C" fn system_bus_connect() -> Int32 = "oqs_system_bus_connect"

///|
extern "C" fn session_bus_connect() -> Int32 = "oqs_session_bus_connect"

///|
extern "C" fn system_uid() -> Int32 = "oqs_system_uid"

///|
pub suberror BusError {
  BusError(String)
}

///|
/// An asynchronous connection to the local system D-Bus.
/// Calls and reads must be serialized by the owner.
pub struct SystemBus {
  stream : @raw_fd.RawFdStream
  mut serial : Int32
  signals : Array[Bytes]
  write_lock : @async.Mutex
}

///|
/// Connect using D-Bus EXTERNAL authentication and register with Hello.
pub async fn SystemBus::connect() -> SystemBus {
  connect_bus_fd(system_bus_connect())
}

///|
/// Connect to the user's session D-Bus.
pub async fn SystemBus::connect_session() -> SystemBus {
  connect_bus_fd(session_bus_connect())
}

///|
async fn connect_bus_fd(fd : Int32) -> SystemBus {
  if fd < 0 {
    raise BusError("cannot connect to system bus (errno \{-fd})")
  }
  let stream = @raw_fd.RawFdStream(fd)
  errdefer stream.close()
  let uid = system_uid().to_string()
  let hex = StringBuilder()
  for b in @utf8.encode(uid) {
    hex.write_string(b.to_int().to_string(radix=16))
  }
  stream.write("\u{0}AUTH EXTERNAL \{hex.to_string()}\r\n")
  let response = stream.read_until("\r\n")
  guard response is Some(line) && line.has_prefix("OK ") else {
    raise BusError("system bus authentication failed")
  }
  stream.write("BEGIN\r\n")
  let bus : SystemBus = {
    stream,
    serial: 1,
    signals: [],
    write_lock: @async.Mutex(),
  }
  ignore(
    bus.call(
      "org.freedesktop.DBus", "/org/freedesktop/DBus", "org.freedesktop.DBus", "Hello",
      b"", "",
    ),
  )
  bus
}

///|
pub fn SystemBus::close(self : SystemBus) -> Unit {
  self.stream.close()
}

///|
async fn SystemBus::read_raw(self : SystemBus) -> Bytes {
  let header = self.stream.read_exactly(16)
  if header[0] != b'l' || header[3] != b'\x01' {
    raise BusError("unsupported D-Bus message encoding")
  }
  let body_length = @dbus.read_le_u32_at(header, 4)
  let fields_length = @dbus.read_le_u32_at(header, 12)
  if body_length < 0 ||
    fields_length < 0 ||
    body_length > 16777216 ||
    fields_length > 65536 {
    raise BusError("D-Bus message exceeds size limit")
  }
  let padded_fields = (fields_length + 7) & -8
  let rest = self.stream.read_exactly(padded_fields + body_length)
  header + rest
}

///|
/// Make a serialized D-Bus method call; signals received while waiting are queued.
pub async fn SystemBus::call(
  self : SystemBus,
  destination : String,
  path : String,
  interface : String,
  method_name : String,
  body : Bytes,
  signature : String,
) -> Bytes {
  let serial = self.serial
  if serial == 2147483647 {
    raise BusError("D-Bus serial exhausted")
  }
  self.serial += 1
  self.write_raw(
    @dbus.build_method_call(
      destination, path, interface, method_name, body, signature, serial,
    ),
  )
  while true {
    let raw = self.read_raw()
    let header = @dbus.parse_header_fields(raw)
    guard @dbus.parse_message(raw) is Some(message) else {
      raise BusError("malformed D-Bus message")
    }
    if message.msg_type == b'\x04' {
      if self.signals.length() >= 1024 {
        raise BusError("D-Bus signal queue overflow")
      }
      self.signals.push(raw)
    } else if header.reply_serial == Some(serial) {
      if message.msg_type == b'\x03' {
        raise method_error(raw, message, interface, method_name)
      }
      if message.msg_type != b'\x02' {
        raise BusError("unexpected D-Bus reply")
      }
      return message.body
    }
  }
  abort("unreachable")
}

///|
/// Read the next signal, including signals queued during method calls.
pub async fn SystemBus::next_signal(self : SystemBus) -> Bytes {
  if !self.signals.is_empty() {
    return self.signals.remove(0)
  }
  while true {
    let raw = self.read_raw()
    guard @dbus.parse_message(raw) is Some(message) else {
      raise BusError("malformed D-Bus message")
    }
    if message.msg_type == b'\x04' {
      return raw
    }
  }
  abort("unreachable")
}

///|
async fn SystemBus::write_raw(self : SystemBus, data : Bytes) -> Unit {
  self.write_lock.acquire()
  defer self.write_lock.release()
  self.stream.write(data)
}

///|
fn SystemBus::next_serial(self : SystemBus) -> Int32 raise BusError {
  let serial = self.serial
  if serial == 2147483647 {
    raise BusError("D-Bus serial exhausted")
  }
  self.serial += 1
  serial
}

///|
/// Call a method while also servicing inbound D-Bus method requests.
async fn SystemBus::call_serving(
  self : SystemBus,
  destination : String,
  path : String,
  interface : String,
  method_name : String,
  body : Bytes,
  signature : String,
  handle : async (Bytes) -> Unit,
) -> Bytes {
  let serial = self.next_serial()
  self.write_raw(
    @dbus.build_method_call(
      destination, path, interface, method_name, body, signature, serial,
    ),
  )
  for ;; {
    let raw = self.read_raw()
    let headers = @dbus.parse_header_fields(raw)
    guard @dbus.parse_message(raw) is Some(message) else {
      raise BusError("malformed D-Bus message")
    }
    if message.msg_type == b'\x01' {
      handle(raw)
    } else if message.msg_type == b'\x04' {
      if self.signals.length() >= 1024 {
        raise BusError("D-Bus signal queue overflow")
      }
      self.signals.push(raw)
    } else if headers.reply_serial == Some(serial) {
      if message.msg_type == b'\x03' {
        raise method_error(raw, message, interface, method_name)
      }
      if message.msg_type != b'\x02' {
        raise BusError("unexpected D-Bus reply")
      }
      return message.body
    }
  }
  abort("unreachable")
}

///|
async fn SystemBus::reply(
  self : SystemBus,
  raw : Bytes,
  body : Bytes,
  signature : String,
) -> Unit {
  let header = @dbus.parse_header_fields(raw)
  guard @dbus.parse_message(raw) is Some(message) &&
    header.sender is Some(sender) else {
    raise BusError("invalid D-Bus method call")
  }
  let serial = self.next_serial()
  self.write_raw(
    @dbus.build_method_return(sender, message.serial, body, signature, serial),
  )
}

///|
async fn SystemBus::emit(
  self : SystemBus,
  path : String,
  interface : String,
  method_name : String,
  body : Bytes,
  signature : String,
) -> Unit {
  let serial = self.next_serial()
  self.write_raw(
    @dbus.build_signal(path, interface, method_name, body, signature, serial),
  )
}

///|
/// moondbus does not expose header field 4 (ERROR_NAME).
fn error_reply_name(raw : Bytes) -> String? raise BusError {
  guard raw.length() >= 16 else { return None }
  let size = @dbus.read_le_u32_at(raw, 12)
  guard size >= 0 && size <= raw.length() - 16 else { return None }
  let end = 16 + size
  let cursor : Cursor = { bytes: raw[:end].to_owned(), pos: 16, }
  while cursor.pos < end {
    cursor.align(8)
    let code = cursor.octet()
    let value = cursor.value(VariantType, 0)
    if code == 4 && value is VariantValue("s", StringValue(name)) {
      return Some(name)
    }
  }
  None
}

///|
fn method_error(
  raw : Bytes,
  message : @dbus.Message,
  interface : String,
  method_name : String,
) -> BusError {
  let name = (error_reply_name(raw) catch { _ => None }).unwrap_or(
    "unknown D-Bus error",
  )
  let detail = if @dbus.parse_header_fields(raw).signature is Some(signature) &&
    signature.has_prefix("s") {
    let cursor : Cursor = { bytes: message.body, pos: 0, }
    cursor.text(false) catch {
      _ => ""
    }
  } else {
    ""
  }
  let prefix = "D-Bus method failed: \{interface}.\{method_name}: \{name}"
  BusError(if detail == "" { prefix } else { prefix + ": " + detail })
}
