///|
fn append_number_field(
  out : Array[Byte],
  number : Int32,
  value : UInt64,
) -> Unit {
  append_varint(out, (number * 8).to_uint64())
  append_varint(out, value)
}

///|
/// Wrap a V1 Nearby Connections message in an OfflineFrame.
pub fn offline_frame(
  frame_type : Int32,
  body_field : Int32,
  body : Bytes,
) -> Bytes {
  let v1 : Array[Byte] = []
  append_number_field(v1, 1, frame_type.to_uint64())
  append_bytes_field(v1, body_field, body)
  let frame : Array[Byte] = []
  append_number_field(frame, 1, 1UL)
  append_bytes_field(frame, 2, Bytes::from_array(v1))
  Bytes::from_array(frame)
}

///|
/// Parse and validate an OfflineFrame, returning its V1 message type and body.
pub fn parse_offline_frame(frame : Bytes) -> Result[(Int32, Bytes), String] {
  let outer = match decode_fields(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(outer, 1) != Some(1UL) {
    return Err("unsupported OfflineFrame version")
  }
  guard field_bytes(outer, 2) is Some(v1_bytes) else {
    return Err("missing V1 frame")
  }
  let v1 = match decode_fields(v1_bytes) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(v1, 1) is Some(kind) else {
    return Err("missing frame type")
  }
  if kind < 1UL || kind > 13UL {
    return Err("unsupported frame type")
  }
  guard field_bytes(v1, kind.to_int() + 1) is Some(body) else {
    return Err("missing frame body")
  }
  Ok((kind.to_int(), body))
}

///|
/// Serialize a connection request. Strings must be supplied as UTF-8 bytes.
pub fn connection_request(
  endpoint_id : Bytes,
  endpoint_name : Bytes,
  endpoint_info : Bytes,
  nonce : Int32,
  medium : Int32,
) -> Bytes {
  connection_request_with_media(
    endpoint_id,
    endpoint_name,
    endpoint_info,
    nonce,
    if medium == 4 {
      [4, 5]
    } else {
      [medium]
    },
  )
}

///|
/// Serialize a connection request advertising the specified upgrade media.
pub fn connection_request_with_media(
  endpoint_id : Bytes,
  endpoint_name : Bytes,
  endpoint_info : Bytes,
  nonce : Int32,
  media : Array[Int32],
) -> Bytes {
  let body : Array[Byte] = []
  append_bytes_field(body, 1, endpoint_id)
  append_bytes_field(body, 2, endpoint_name)
  append_number_field(body, 4, nonce.to_uint64())
  for medium in media {
    append_number_field(body, 5, medium.to_uint64())
  }
  append_bytes_field(body, 6, endpoint_info)
  offline_frame(1, 2, Bytes::from_array(body))
}

///|
/// Serialize an accepted Nearby Connections response for an unknown OS.
pub fn connection_accept() -> Bytes {
  let os : Array[Byte] = []
  append_number_field(os, 1, 100UL)
  let body : Array[Byte] = []
  append_number_field(body, 1, 0UL)
  append_number_field(body, 3, 1UL)
  append_bytes_field(body, 4, Bytes::from_array(os))
  offline_frame(2, 3, Bytes::from_array(body))
}

///|
pub fn connection_response_accepted(frame : Bytes) -> Result[Bool, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 2 {
    return Err("expected connection response")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok(field_number(fields, 3) == Some(1UL))
}

///|
/// Return the peer's advertised safe-disconnect version, if present. This is
/// only a capability announcement; it does not mean that it was negotiated.
pub fn connection_response_safe_disconnect_version(
  frame : Bytes,
) -> Result[UInt64?, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 2 {
    return Err("expected connection response")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok(field_number(fields, 7))
}

///|
/// Return a keepalive acknowledgement for a request, or None for an ACK.
pub fn keepalive_ack(frame : Bytes) -> Result[Bytes?, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 5 {
    return Err("expected keepalive")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(fields, 1).unwrap_or(0UL) != 0UL {
    return Ok(None)
  }
  let ack : Array[Byte] = []
  append_number_field(ack, 1, 1UL)
  append_number_field(ack, 2, field_number(fields, 2).unwrap_or(0UL))
  Ok(Some(offline_frame(5, 6, Bytes::from_array(ack))))
}

///|
/// Extract endpoint info advertised by the initiating peer.
pub fn connection_request_endpoint(frame : Bytes) -> Result[Bytes, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 1 {
    return Err("expected connection request")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok(field_bytes(fields, 6).unwrap_or(b""))
}

///|
/// Read the initiating endpoint ID from a connection request.
pub fn connection_request_id(frame : Bytes) -> Result[Bytes, String] {
  let (kind, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 1 {
    return Err("expected connection request")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(fields, 1) is Some(id) && id.length() == 4 else {
    return Err("invalid endpoint ID")
  }
  Ok(id)
}

///|
/// Check the upgrade media announced by the initiator.
pub fn connection_request_supports(frame : Bytes, medium : Int32) -> Bool {
  let (_, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(_) => return false
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(_) => return false
  }
  for f in fields {
    if f.number != 5 {
      continue
    }
    if f.wire == 0 && f.number_value == medium.to_uint64() {
      return true
    }
    if f.wire == 2 {
      let mut pos = 0
      while pos < f.bytes_value.length() {
        let (value, next) = match read_varint(f.bytes_value, pos) {
          Ok(v) => v
          Err(_) => break
        }
        if value == medium.to_uint64() {
          return true
        }
        pos = next
      }
    }
  }
  false
}

///|
/// Decode medium numbers from both protobuf repeated and packed representations.
pub fn connection_request_mediums(frame : Bytes) -> Array[Int32] {
  let (_, body) = match parse_offline_frame(frame) {
    Ok(v) => v
    Err(_) => return []
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(_) => return []
  }
  let values : Array[Int32] = []
  for f in fields {
    if f.number != 5 {
      continue
    }
    if f.wire == 0 {
      values.push(f.number_value.to_int())
    }
    if f.wire == 2 {
      let mut pos = 0
      while pos < f.bytes_value.length() {
        let (value, next) = match read_varint(f.bytes_value, pos) {
          Ok(v) => v
          Err(_) => break
        }
        values.push(value.to_int())
        pos = next
      }
    }
  }
  values
}
