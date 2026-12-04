///|
/// One Nearby Connections DATA packet. IDs retain their raw 64-bit protobuf value.
pub(all) struct PayloadChunk {
  id : UInt64
  kind : Int32
  total_size : UInt64
  offset : UInt64
  index : UInt64
  last : Bool
  data : Bytes
}

///|
/// Serialize a payload chunk as an OfflineFrame.
pub fn payload_frame(chunk : PayloadChunk) -> Result[Bytes, String] {
  if chunk.kind != 1 && chunk.kind != 2 && chunk.kind != 3 {
    return Err("invalid payload kind")
  }
  if chunk.total_size > 9223372036854775807UL ||
    chunk.offset > chunk.total_size ||
    chunk.data.length().to_uint64() > chunk.total_size - chunk.offset {
    return Err("invalid payload size or offset")
  }
  if chunk.last &&
    chunk.offset + chunk.data.length().to_uint64() != chunk.total_size {
    return Err("last chunk does not complete payload")
  }
  let header : Array[Byte] = []
  append_number_field(header, 1, chunk.id)
  append_number_field(header, 2, chunk.kind.to_uint64())
  append_number_field(header, 3, chunk.total_size)
  let data : Array[Byte] = []
  append_number_field(data, 1, if chunk.last { 1UL } else { 0UL })
  append_number_field(data, 2, chunk.offset)
  if chunk.data.length() > 0 {
    append_bytes_field(data, 3, chunk.data)
  }
  append_number_field(data, 4, chunk.index)
  let packet : Array[Byte] = []
  append_number_field(packet, 1, 1UL)
  append_bytes_field(packet, 2, Bytes::from_array(header))
  append_bytes_field(packet, 3, Bytes::from_array(data))
  Ok(offline_frame(3, 4, Bytes::from_array(packet)))
}

///|
/// Decode a DATA packet and validate lengths before it reaches a file writer.
pub fn parse_payload_frame(frame : Bytes) -> Result[PayloadChunk, String] {
  let (kind, packet_bytes) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 3 {
    return Err("expected payload transfer")
  }
  let packet = match decode_fields(packet_bytes) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(packet, 1) != Some(1UL) {
    return Err("expected payload data")
  }
  guard field_bytes(packet, 2) is Some(header_bytes) else {
    return Err("missing payload header")
  }
  guard field_bytes(packet, 3) is Some(chunk_bytes) else {
    return Err("missing payload chunk")
  }
  let header = match decode_fields(header_bytes) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let chunk = match decode_fields(chunk_bytes) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(header, 1) is Some(id) else {
    return Err("missing payload ID")
  }
  guard field_number(header, 2) is Some(payload_kind) else {
    return Err("missing payload type")
  }
  guard field_number(header, 3) is Some(total_size) else {
    return Err("missing payload size")
  }
  let offset = field_number(chunk, 2).unwrap_or(0UL)
  let flags = field_number(chunk, 1).unwrap_or(0UL)
  let index = field_number(chunk, 4).unwrap_or(0UL)
  let data = field_bytes(chunk, 3).unwrap_or(b"")
  if payload_kind < 1UL ||
    payload_kind > 3UL ||
    total_size > 9223372036854775807UL ||
    offset > total_size ||
    data.length().to_uint64() > total_size - offset {
    return Err("invalid payload type, size or offset")
  }
  let last = (flags & 1UL) != 0UL
  if last && offset + data.length().to_uint64() != total_size {
    return Err("incomplete payload")
  }
  Ok({ id, kind: payload_kind.to_int(), total_size, offset, index, last, data, })
}

///|
/// Return the Connections payload packet type (DATA, CONTROL, or PAYLOAD_ACK).
pub fn payload_packet_type(frame : Bytes) -> Result[Int32, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 3 {
    return Err("expected payload transfer")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(fields, 1) is Some(packet_type) else {
    return Err("missing payload packet type")
  }
  if packet_type < 1UL || packet_type > 3UL {
    return Err("invalid payload packet type")
  }
  Ok(packet_type.to_int())
}

///|
/// Acknowledge a successfully received payload to the sender.
pub fn payload_received_ack(id : UInt64) -> Bytes {
  let header : Array[Byte] = []
  append_number_field(header, 1, id)
  let packet : Array[Byte] = []
  append_number_field(packet, 1, 3UL)
  append_bytes_field(packet, 2, Bytes::from_array(header))
  offline_frame(3, 4, Bytes::from_array(packet))
}

///|
/// Report that a file payload could not be received.
pub fn payload_failed_ack(id : UInt64) -> Bytes {
  payload_control(id, 1UL)
}

///|
fn payload_control(id : UInt64, event : UInt64) -> Bytes {
  let header : Array[Byte] = []
  append_number_field(header, 1, id)
  let control : Array[Byte] = []
  append_number_field(control, 1, event)
  let packet : Array[Byte] = []
  append_number_field(packet, 1, 2UL)
  append_bytes_field(packet, 2, Bytes::from_array(header))
  append_bytes_field(packet, 4, Bytes::from_array(control))
  offline_frame(3, 4, Bytes::from_array(packet))
}

///|
/// Return the payload ID and event from a CONTROL or PAYLOAD_ACK packet.
/// Event 1 means error, 2 means cancelled, and 3 means received.
pub fn parse_payload_control(frame : Bytes) -> Result[(UInt64, Int32), String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 3 {
    return Err("expected payload transfer")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(fields, 1) is Some(packet_type) else {
    return Err("missing packet type")
  }
  if packet_type != 2UL && packet_type != 3UL {
    return Err("expected control packet")
  }
  guard field_bytes(fields, 2) is Some(header) else {
    return Err("missing payload header")
  }
  let header_fields = match decode_fields(header) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(header_fields, 1) is Some(id) else {
    return Err("missing payload ID")
  }
  if packet_type == 3UL {
    return Ok((id, 3))
  }
  guard field_bytes(fields, 4) is Some(control) else {
    return Err("missing payload control")
  }
  let control_fields = match decode_fields(control) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(control_fields, 1) is Some(event) else {
    return Err("missing control event")
  }
  if event < 1UL || event > 3UL {
    return Err("unknown control event")
  }
  Ok((id, event.to_int()))
}
