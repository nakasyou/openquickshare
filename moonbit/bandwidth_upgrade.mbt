///|
/// A Wi-Fi LAN candidate advertised over an authenticated Nearby channel.
#derive(Eq, Debug)
pub(all) struct UpgradeAddress {
  ip : Bytes
  port : Int32
}

///|
#derive(Eq, Debug)
pub(all) struct UpgradePath {
  addresses : Array[UpgradeAddress]
  introduction_ack : Bool
}

///|
/// An authenticated bandwidth-upgrade negotiation event.
#derive(Eq, Debug)
pub(all) enum UpgradeEvent {
  PathAvailable(UpgradePath)
  LastWrite
  SafeToClose
  Introduction(Bytes, Bool)
  Failure
  IntroductionAck
  Other(Int32)
}

///|
fn valid_upgrade_address(ip : Bytes, port : Int32) -> Bool {
  if port < 1 || port > 65535 {
    return false
  }
  if ip.length() == 4 {
    // Reject unspecified, loopback, multicast and IPv4 link-local addresses.
    return ip[0] != b'\x00' &&
      ip[0] != b'\x7f' &&
      ip[0].to_int() < 224 &&
      !(ip[0] == b'\xa9' && ip[1] == b'\xfe')
  }
  if ip.length() == 16 {
    let mut zero = true
    for b in ip {
      if b != b'\x00' {
        zero = false
      }
    }
    if zero ||
      ip[0] == b'\xff' ||
      (ip[0] == b'\xfe' && (ip[1].to_int() & 0xc0) == 0x80) {
      return false
    }
    let mut loopback = ip[15] == b'\x01'
    for i = 0; i < 15; i = i + 1 {
      if ip[i] != b'\x00' {
        loopback = false
      }
    }
    return !loopback
  }
  false
}

///|
/// Encode an upgrade event without changing device-channel encryption.
pub fn upgrade_event_frame(event : Int32) -> Bytes {
  let body : Array[Byte] = []
  append_number_field(body, 1, event.to_uint64())
  offline_frame(4, 5, Bytes::from_array(body))
}

///|
pub fn upgrade_introduction(
  endpoint_id : Bytes,
  disable_encryption~ : Bool = false,
) -> Bytes {
  let introduction : Array[Byte] = []
  append_bytes_field(introduction, 1, endpoint_id)
  append_number_field(
    introduction,
    2,
    if disable_encryption {
      1UL
    } else {
      0UL
    },
  )
  let body : Array[Byte] = []
  append_number_field(body, 1, 4UL)
  append_bytes_field(body, 3, Bytes::from_array(introduction))
  offline_frame(4, 5, Bytes::from_array(body))
}

///|
pub fn upgrade_lan_path(
  addresses : Array[UpgradeAddress],
) -> Result[Bytes, String] {
  if addresses.is_empty() {
    return Err("no LAN upgrade addresses")
  }
  let socket : Array[Byte] = []
  for addr in addresses {
    if !valid_upgrade_address(addr.ip, addr.port) {
      return Err("invalid LAN upgrade address")
    }
    let candidate : Array[Byte] = []
    append_bytes_field(candidate, 1, addr.ip)
    append_number_field(candidate, 2, addr.port.to_uint64())
    append_bytes_field(socket, 3, Bytes::from_array(candidate))
  }
  let last = addresses[addresses.length() - 1]
  if last.ip.length() == 4 {
    append_bytes_field(socket, 1, last.ip)
    append_number_field(socket, 2, last.port.to_uint64())
  }
  let path : Array[Byte] = []
  append_number_field(path, 1, 5UL)
  append_bytes_field(path, 3, Bytes::from_array(socket))
  append_number_field(path, 9, 1UL)
  let body : Array[Byte] = []
  append_number_field(body, 1, 1UL)
  append_bytes_field(body, 2, Bytes::from_array(path))
  Ok(offline_frame(4, 5, Bytes::from_array(body)))
}

///|
/// Parse negotiation data, rejecting unusable LAN addresses and malformed frames.
pub fn parse_upgrade_event(frame : Bytes) -> Result[UpgradeEvent, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 4 {
    return Err("expected bandwidth upgrade frame")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let event = field_number(fields, 1).unwrap_or(0UL)
  match event {
    1UL => {
      guard field_bytes(fields, 2) is Some(path_bytes) else {
        return Err("missing upgrade path")
      }
      let path = match decode_fields(path_bytes) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      if field_number(path, 1) != Some(5UL) {
        return Ok(Other(1))
      }
      guard field_bytes(path, 3) is Some(socket_bytes) else {
        return Err("missing LAN socket")
      }
      let socket = match decode_fields(socket_bytes) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      let addresses : Array[UpgradeAddress] = []
      let mut has_candidates = false
      for f in socket {
        if f.number == 3 && f.wire == 2 {
          has_candidates = true
          let candidate = match decode_fields(f.bytes_value) {
            Ok(v) => v
            Err(e) => return Err(e)
          }
          let ip = field_bytes(candidate, 1).unwrap_or(b"")
          let raw_port = field_number(candidate, 2).unwrap_or(0UL)
          if raw_port <= 65535UL && valid_upgrade_address(ip, raw_port.to_int()) {
            addresses.push({ ip, port: raw_port.to_int(), })
          }
        }
      }
      if !has_candidates {
        let ip = field_bytes(socket, 1).unwrap_or(b"")
        let raw_port = field_number(socket, 2).unwrap_or(0UL)
        if raw_port <= 65535UL && valid_upgrade_address(ip, raw_port.to_int()) {
          addresses.push({ ip, port: raw_port.to_int(), })
        }
      }
      if addresses.is_empty() {
        return Err("no usable LAN upgrade address")
      }
      Ok(
        PathAvailable({
          addresses,
          introduction_ack: field_number(path, 9).unwrap_or(0UL) != 0UL,
        }),
      )
    }
    2UL => Ok(LastWrite)
    3UL => Ok(SafeToClose)
    4UL => {
      guard field_bytes(fields, 3) is Some(intro_bytes) else {
        return Err("missing client introduction")
      }
      let intro = match decode_fields(intro_bytes) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      let endpoint = field_bytes(intro, 1).unwrap_or(b"")
      if endpoint.length() != 4 {
        return Err("invalid endpoint ID")
      }
      Ok(Introduction(endpoint, field_number(intro, 2).unwrap_or(0UL) != 0UL))
    }
    5UL => Ok(Failure)
    6UL => Ok(IntroductionAck)
    _ => Ok(Other(event.to_int()))
  }
}

///|
/// Request the peer to offer a Wi-Fi LAN upgrade path.
pub fn upgrade_lan_request() -> Bytes {
  let request : Array[Byte] = []
  append_bytes_field(request, 1, b"\x05")
  let metadata : Array[Byte] = []
  // Android checks for the presence of the client-role field when deciding
  // whether to process a path request. Explicitly report it as unsupported:
  // this request asks for LAN only and does not enable Wi-Fi Direct.
  append_bytes_field(metadata, 12, b"\x10\x00")
  append_bytes_field(request, 2, Bytes::from_array(metadata))
  let path : Array[Byte] = []
  append_number_field(path, 1, 5UL)
  append_bytes_field(path, 10, Bytes::from_array(request))
  let body : Array[Byte] = []
  append_number_field(body, 1, 7UL)
  append_bytes_field(body, 2, Bytes::from_array(path))
  offline_frame(4, 5, Bytes::from_array(body))
}

///|
/// Tell the peer that a path could not be used, retaining its path metadata.
pub fn upgrade_failure(offered_frame : Bytes) -> Result[Bytes, String] {
  let (kind, body) = match parse_offline_frame(offered_frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 4 {
    return Err("expected bandwidth upgrade frame")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(fields, 2) is Some(path) else {
    return Err("missing upgrade path")
  }
  let failure : Array[Byte] = []
  append_number_field(failure, 1, 5UL)
  append_bytes_field(failure, 2, path)
  Ok(offline_frame(4, 5, Bytes::from_array(failure)))
}

///|
/// Reply to or request Nearby's latest supported upgrade media.
pub fn upgrade_retry(request : Bool) -> Bytes {
  let body : Array[Byte] = []
  append_number_field(body, 1, 5UL)
  append_number_field(body, 1, 4UL)
  append_number_field(body, 2, if request { 1UL } else { 0UL })
  offline_frame(12, 13, Bytes::from_array(body))
}

///|
/// Return whether a retry message requests a response and supports LAN.
pub fn parse_upgrade_retry(frame : Bytes) -> Result[(Bool, Bool), String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 12 {
    return Err("expected bandwidth upgrade retry")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let mut lan = false
  for f in fields {
    if f.number == 1 && f.wire == 0 && f.number_value == 5UL {
      lan = true
    }
    if f.number == 1 && f.wire == 2 {
      let mut pos = 0
      while pos < f.bytes_value.length() {
        let (value, next) = match read_varint(f.bytes_value, pos) {
          Ok(v) => v
          Err(_) => return Err("invalid packed upgrade media")
        }
        if value == 5UL {
          lan = true
        }
        pos = next
      }
    }
  }
  Ok((field_number(fields, 2).unwrap_or(0UL) != 0UL, lan))
}

///|
/// Request a peer-hosted Wi-Fi Direct group for a P2P client.
pub fn upgrade_direct_request() -> Bytes {
  let role : Array[Byte] = []
  append_number_field(role, 2, 1UL)
  let metadata : Array[Byte] = []
  append_bytes_field(metadata, 12, Bytes::from_array(role))
  let request : Array[Byte] = []
  append_bytes_field(request, 1, b"\x08")
  append_bytes_field(request, 2, Bytes::from_array(metadata))
  let path : Array[Byte] = []
  append_number_field(path, 1, 8UL)
  append_bytes_field(path, 10, Bytes::from_array(request))
  let body : Array[Byte] = []
  append_number_field(body, 1, 7UL)
  append_bytes_field(body, 2, Bytes::from_array(path))
  offline_frame(4, 5, Bytes::from_array(body))
}

///|
/// Peer-hosted Wi-Fi Direct credentials. Treat `password` and `pin` as secrets.
pub struct DirectUpgradePath {
  ssid : String
  password : String
  device_name : String
  pin : String
  gateway : String
  port : Int32
  frequency : Int32
  introduction_ack : Bool
  disable_encryption : Bool
}

///|
fn upgrade_utf8_field(
  fields : Array[ProtoField],
  number : Int32,
) -> Result[String, String] {
  let bytes = field_bytes(fields, number).unwrap_or(b"")
  if bytes.length() > 256 {
    return Err("Wi-Fi Direct field too long")
  }
  let value = @utf8.decode(bytes) catch {
    _ => return Err("invalid Wi-Fi Direct UTF-8")
  }
  if value.contains("\u{0}") || value.contains("\n") || value.contains("\r") {
    return Err("invalid Wi-Fi Direct field")
  }
  Ok(value)
}

///|
/// Decode a Wi-Fi Direct offer without logging credentials or using them as
/// shell command text. The caller must establish the network before TCP.
pub fn parse_direct_upgrade_path(
  frame : Bytes,
) -> Result[DirectUpgradePath, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(value) => value
    Err(e) => return Err(e)
  }
  if kind != 4 {
    return Err("expected bandwidth upgrade frame")
  }
  let event = match decode_fields(body) {
    Ok(value) => value
    Err(e) => return Err(e)
  }
  if field_number(event, 1) != Some(1UL) {
    return Err("expected upgrade offer")
  }
  guard field_bytes(event, 2) is Some(path_bytes) else {
    return Err("missing upgrade path")
  }
  let path = match decode_fields(path_bytes) {
    Ok(value) => value
    Err(e) => return Err(e)
  }
  if field_number(path, 1) != Some(8UL) {
    return Err("not a Wi-Fi Direct offer")
  }
  guard field_bytes(path, 6) is Some(raw) else {
    return Err("missing Wi-Fi Direct credentials")
  }
  let fields = match decode_fields(raw) {
    Ok(value) => value
    Err(e) => return Err(e)
  }
  let ssid = match upgrade_utf8_field(fields, 1) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let password = match upgrade_utf8_field(fields, 2) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let gateway = match upgrade_utf8_field(fields, 5) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let pin = match upgrade_utf8_field(fields, 8) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let device_name = match upgrade_utf8_field(fields, 9) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let port = field_number(fields, 3).unwrap_or(0UL)
  let frequency = field_number(fields, 4).unwrap_or(0UL)
  if port == 0UL || port > 65535UL || frequency > 100000UL {
    return Err("invalid Wi-Fi Direct connection parameters")
  }
  if ssid == "" && device_name == "" {
    return Err("missing Wi-Fi Direct peer identity")
  }
  if ssid != "" && password == "" {
    return Err("missing Wi-Fi Direct password")
  }
  if device_name != "" && pin != "" && pin.length() != 8 {
    return Err("invalid Wi-Fi Direct PIN")
  }
  Ok({
    ssid,
    password,
    device_name,
    pin,
    gateway,
    port: port.to_int(),
    frequency: frequency.to_int(),
    introduction_ack: field_number(path, 9).unwrap_or(0UL) != 0UL,
    disable_encryption: field_number(path, 7).unwrap_or(0UL) != 0UL,
  })
}

///|
/// Non-secret summary useful when diagnosing Wi-Fi Direct interoperability.
pub fn DirectUpgradePath::connection_kind(self : DirectUpgradePath) -> String {
  if self.device_name != "" && self.pin != "" {
    "device-name-pin"
  } else if self.ssid != "" && self.password != "" {
    "ssid-password"
  } else {
    "unsupported"
  }
}

///|
pub fn DirectUpgradePath::ssid(self : DirectUpgradePath) -> String {
  self.ssid
}

///|
pub fn DirectUpgradePath::password(self : DirectUpgradePath) -> String {
  self.password
}

///|
pub fn DirectUpgradePath::gateway(self : DirectUpgradePath) -> String {
  self.gateway
}

///|
pub fn DirectUpgradePath::port(self : DirectUpgradePath) -> Int32 {
  self.port
}

///|
pub fn DirectUpgradePath::frequency(self : DirectUpgradePath) -> Int32 {
  self.frequency
}

///|
pub fn DirectUpgradePath::introduction_ack(self : DirectUpgradePath) -> Bool {
  self.introduction_ack
}

///|
pub fn DirectUpgradePath::disable_encryption(self : DirectUpgradePath) -> Bool {
  self.disable_encryption
}
