///|
/// Maximum size of a reassembled Nearby BLE socket message.
pub let weave_max_message : Int32 = 4 * 1024 * 1024

///|
/// State for fragmentation and reassembly after a Weave handshake.
pub struct Weave {
  packet_size : Int32
  mut tx_counter : Int32
  mut rx_counter : Int32
  mut receiving : Bool
  mut failed : Bool
  pending : Array[Byte]
}

///|
/// Packet counter 1 is used after the version-1 handshake.
pub fn Weave::new(packet_size : Int32) -> Result[Weave, String] {
  if packet_size < 20 || packet_size > 512 {
    return Err("invalid Weave packet size")
  }
  Ok({
    packet_size,
    tx_counter: 1,
    rx_counter: 1,
    receiving: false,
    failed: false,
    pending: [],
  })
}

///|
/// Fragment one message into ordered GATT writes. Mutates the transmit counter.
pub fn Weave::fragment(
  self : Weave,
  message : Bytes,
) -> Result[Array[Bytes], String] {
  if self.failed {
    return Err("Weave stream is closed")
  }
  if message.length() == 0 || message.length() > weave_max_message {
    return Err("invalid Weave message length")
  }
  let packets : Array[Bytes] = []
  let mut offset = 0
  while offset < message.length() {
    let end = if message.length() - offset < self.packet_size - 1 {
      message.length()
    } else {
      offset + self.packet_size - 1
    }
    let flags = (if offset == 0 { 8 } else { 0 }) |
      (if end == message.length() { 4 } else { 0 })
    let packet : Array[Byte] = [(self.tx_counter * 16 + flags).to_byte()]
    for i = offset; i < end; i = i + 1 {
      packet.push(message[i])
    }
    packets.push(Bytes::from_array(packet))
    self.tx_counter = (self.tx_counter + 1) % 8
    offset = end
  }
  Ok(packets)
}

///|
/// Consume one GATT notification. A malformed packet permanently closes the stream.
pub fn Weave::consume(self : Weave, packet : Bytes) -> Result[Bytes?, String] {
  if self.failed {
    return Err("Weave stream is closed")
  }
  if packet.length() < 2 || packet.length() > self.packet_size {
    self.failed = true
    return Err("invalid Weave packet size")
  }
  let header = packet[0].to_int()
  let counter = (header >> 4) & 7
  let first = (header & 8) != 0
  let last = (header & 4) != 0
  if (header & 128) != 0 ||
    counter != self.rx_counter ||
    first == self.receiving ||
    packet.length() - 1 > weave_max_message - self.pending.length() {
    self.failed = true
    return Err("invalid Weave packet sequence")
  }
  self.rx_counter = (self.rx_counter + 1) % 8
  for i = 1; i < packet.length(); i = i + 1 {
    self.pending.push(packet[i])
  }
  self.receiving = !last
  if last {
    let data = Bytes::from_array(self.pending)
    self.pending.clear()
    Ok(Some(data))
  } else {
    Ok(None)
  }
}

///|
/// Wrap a Connections frame in the Nearby BLE socket protocol.
pub fn ble_socket_frame(frame : Bytes) -> Result[Bytes, String] {
  if frame.length() == 0 || frame.length() > weave_max_message - 7 {
    return Err("invalid BLE frame length")
  }
  let out : Array[Byte] = [b'\xfc', b'\x9f', b'\x5e']
  dns_u32(out, frame.length())
  for b in frame {
    out.push(b)
  }
  Ok(Bytes::from_array(out))
}

///|
/// Parse a Nearby BLE socket data message, validating its service and length.
pub fn parse_ble_socket_frame(message : Bytes) -> Result[Bytes, String] {
  if message.length() < 8 ||
    message.length() > weave_max_message ||
    message[0] != b'\xfc' ||
    message[1] != b'\x9f' ||
    message[2] != b'\x5e' {
    return Err("invalid BLE socket message")
  }
  let length = (message[3].to_uint() << 24) |
    (message[4].to_uint() << 16) |
    (message[5].to_uint() << 8) |
    message[6].to_uint()
  if length != (message.length() - 7).reinterpret_as_uint() {
    return Err("invalid BLE frame length")
  }
  Ok(copy_range(message, 7, message.length()))
}

///|
/// Control introduction identifying the Quick Share service and socket version.
pub fn ble_socket_introduction() -> Bytes {
  let intro : Array[Byte] = []
  append_bytes_field(intro, 1, b"\xfc\x9f\x5e")
  append_number_field(intro, 2, 2UL)
  let control : Array[Byte] = [b'\x00', b'\x00', b'\x00']
  append_number_field(control, 1, 1UL)
  append_bytes_field(control, 2, Bytes::from_array(intro))
  Bytes::from_array(control)
}

///|
/// Acknowledge the byte count of a received Connections frame.
pub fn ble_socket_ack(length : Int32) -> Result[Bytes, String] {
  if length < 1 || length > weave_max_message - 7 {
    return Err("invalid BLE acknowledged size")
  }
  let ack : Array[Byte] = []
  append_bytes_field(ack, 1, b"\xfc\x9f\x5e")
  append_number_field(ack, 2, length.to_uint64())
  let control : Array[Byte] = [b'\x00', b'\x00', b'\x00']
  append_number_field(control, 1, 3UL)
  append_bytes_field(control, 4, Bytes::from_array(ack))
  Ok(Bytes::from_array(control))
}

///|
/// Extract the type of a Nearby BLE socket control message.
pub fn ble_socket_control_type(message : Bytes) -> Result[Int32, String] {
  if message.length() < 3 ||
    message[0] != b'\x00' ||
    message[1] != b'\x00' ||
    message[2] != b'\x00' {
    return Err("not a BLE control message")
  }
  let fields = match decode_fields(copy_range(message, 3, message.length())) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(fields, 1) is Some(kind) else {
    return Err("missing BLE control type")
  }
  if kind < 1UL || kind > 3UL {
    return Err("invalid BLE control type")
  }
  Ok(kind.to_int())
}

///|
/// Build the Nearby Sharing service data used in extended BLE advertising.
pub fn ble_advertisement(
  endpoint : Bytes,
  endpoint_info : Bytes,
  suffix : Bytes,
) -> Result[Bytes, String] {
  if endpoint.length() != 4 ||
    endpoint_info.length() > 255 ||
    suffix.length() != 2 {
    return Err("invalid BLE advertisement")
  }
  let data : Array[Byte] = [b'\x23', b'\xfc', b'\x9f', b'\x5e']
  for b in endpoint {
    data.push(b)
  }
  data.push(endpoint_info.length().to_byte())
  for b in endpoint_info {
    data.push(b)
  }
  for _ in 0..<8 {
    data.push(b'\x00')
  }
  let output : Array[Byte] = [b'\x48', b'\xfc', b'\x9f', b'\x5e']
  dns_u32(output, data.length())
  for b in data {
    output.push(b)
  }
  for b in suffix {
    output.push(b)
  }
  Ok(Bytes::from_array(output))
}

///|
/// Validate a BLE socket introduction for the Quick Share service.
pub fn validate_ble_introduction(message : Bytes) -> Bool {
  if message.length() < 3 ||
    message[0] != b'\x00' ||
    message[1] != b'\x00' ||
    message[2] != b'\x00' {
    return false
  }
  let fields = match decode_fields(copy_range(message, 3, message.length())) {
    Ok(v) => v
    Err(_) => return false
  }
  if field_number(fields, 1) != Some(1UL) {
    return false
  }
  guard field_bytes(fields, 2) is Some(intro) else { return false }
  let detail = match decode_fields(intro) {
    Ok(v) => v
    Err(_) => return false
  }
  field_bytes(detail, 1) == Some(b"\xfc\x9f\x5e") &&
  field_number(detail, 2) == Some(2UL)
}
