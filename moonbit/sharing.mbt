///|
/// File offered in a Nearby Sharing introduction. Names and MIME types are UTF-8.
pub(all) struct ShareFile {
  name : Bytes
  size : UInt64
  payload_id : UInt64
  mime_type : Bytes
}

///|
/// An incoming file or text attachment and its Connections payload type.
pub(all) struct ShareIncoming {
  name : Bytes
  size : UInt64
  payload_id : UInt64
  mime_type : Bytes
  is_text : Bool
}

///|
fn sharing_frame(kind : Int32, body : Bytes) -> Bytes {
  let v1 : Array[Byte] = []
  append_number_field(v1, 1, kind.to_uint64())
  append_bytes_field(v1, kind + 1, body)
  let outer : Array[Byte] = []
  append_number_field(outer, 1, 1UL)
  append_bytes_field(outer, 2, Bytes::from_array(v1))
  Bytes::from_array(outer)
}

///|
/// Parse a Sharing frame, distinct from the surrounding Connections frame.
pub fn parse_sharing_frame(frame : Bytes) -> Result[(Int32, Bytes), String] {
  let outer = match decode_fields(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if field_number(outer, 1) != Some(1UL) {
    return Err("unsupported sharing version")
  }
  guard field_bytes(outer, 2) is Some(v1_bytes) else {
    return Err("missing sharing V1 frame")
  }
  let v1 = match decode_fields(v1_bytes) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(v1, 1) is Some(kind) else {
    return Err("missing sharing frame type")
  }
  if kind == 6UL {
    return Ok((6, b""))
  }
  let body_field = match kind {
    1UL | 2UL | 3UL | 4UL | 5UL => kind.to_int() + 1
    7UL => 7
    8UL => 8
    _ => return Err("unsupported sharing frame type \{kind}")
  }
  guard field_bytes(v1, body_field) is Some(body) else {
    return Err("missing sharing frame body for type \{kind}")
  }
  Ok((kind.to_int(), body))
}

///|
/// Build a multi-file offer. Each item must have a distinct ID and name.
pub fn sharing_introduction(files : Array[ShareFile]) -> Result[Bytes, String] {
  if files.length() == 0 {
    return Err("empty introduction")
  }
  let body : Array[Byte] = []
  for i = 0; i < files.length(); i = i + 1 {
    let file = files[i]
    if file.name.length() == 0 || file.size > 9223372036854775807UL {
      return Err("invalid file metadata")
    }
    for j = 0; j < i; j = j + 1 {
      if files[j].name == file.name || files[j].payload_id == file.payload_id {
        return Err("duplicate file name or payload ID")
      }
    }
    let item : Array[Byte] = []
    append_bytes_field(item, 1, file.name)
    append_number_field(item, 3, file.payload_id)
    append_number_field(item, 4, file.size)
    append_bytes_field(item, 5, file.mime_type)
    append_number_field(item, 6, file.payload_id)
    append_bytes_field(body, 1, Bytes::from_array(item))
  }
  append_number_field(body, 6, 1UL)
  Ok(sharing_frame(1, Bytes::from_array(body)))
}

///|
/// Decode the file metadata in an introduction. The receiver must validate paths.
pub fn parse_sharing_items(
  frame : Bytes,
) -> Result[Array[ShareIncoming], String] {
  let (kind, body) = match parse_sharing_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 1 {
    return Err("expected introduction")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let files : Array[ShareIncoming] = []
  for field in fields {
    if (field.number == 1 || field.number == 2) && field.wire == 2 {
      let item = match decode_fields(field.bytes_value) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      let is_text = field.number == 2
      let name = if is_text {
        b"received-text.txt"
      } else {
        guard field_bytes(item, 1) is Some(value) else {
          return Err("missing file name")
        }
        value
      }
      guard field_number(item, if is_text { 4 } else { 3 }) is Some(payload_id) else {
        return Err("missing payload ID")
      }
      guard field_number(item, if is_text { 5 } else { 4 }) is Some(size) else {
        return Err("missing file size")
      }
      if name.length() == 0 || size > 9223372036854775807UL {
        return Err("invalid file metadata")
      }
      for existing in files {
        if existing.name == name || existing.payload_id == payload_id {
          return Err("duplicate file name or payload ID")
        }
      }
      files.push({
        name,
        size,
        payload_id,
        mime_type: if is_text {
          b"text/plain"
        } else {
          field_bytes(item, 5).unwrap_or(b"")
        },
        is_text,
      })
    }
  }
  if files.length() == 0 {
    return Err("no files in introduction")
  }
  Ok(files)
}

///|
/// Decode an introduction containing only files.
pub fn parse_sharing_introduction(
  frame : Bytes,
) -> Result[Array[ShareFile], String] {
  let items = match parse_sharing_items(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let files : Array[ShareFile] = []
  for item in items {
    if item.is_text {
      return Err("text attachment is not a file")
    }
    files.push({
      name: item.name,
      size: item.size,
      payload_id: item.payload_id,
      mime_type: item.mime_type,
    })
  }
  Ok(files)
}

///|
pub fn sharing_response(accept : Bool) -> Bytes {
  let body : Array[Byte] = []
  append_number_field(body, 1, if accept { 1UL } else { 2UL })
  sharing_frame(2, Bytes::from_array(body))
}

///|
pub fn sharing_response_accepted(frame : Bytes) -> Result[Bool, String] {
  let (kind, body) = match parse_sharing_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 2 {
    return Err("expected sharing response")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  Ok(field_number(fields, 1) == Some(1UL))
}

///|
/// Build a paired-key message. Signatures and QR authentication are supplied by caller.
pub fn sharing_paired_key(
  signed_data : Bytes,
  secret_id_hash : Bytes,
  qr_data : Bytes?,
) -> Bytes {
  let body : Array[Byte] = []
  append_bytes_field(body, 1, signed_data)
  append_bytes_field(body, 2, secret_id_hash)
  match qr_data {
    Some(value) => append_bytes_field(body, 4, value)
    None => ()
  }
  sharing_frame(3, Bytes::from_array(body))
}

///|
/// Extract paired-key material; verification is the caller's responsibility.
pub fn parse_sharing_paired_key(
  frame : Bytes,
) -> Result[(Bytes, Bytes, Bytes?), String] {
  let (kind, body) = match parse_sharing_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 3 {
    return Err("expected paired-key message")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_bytes(fields, 1) is Some(signed_data) else {
    return Err("missing signature")
  }
  guard field_bytes(fields, 2) is Some(secret_id_hash) else {
    return Err("missing secret ID hash")
  }
  Ok((signed_data, secret_id_hash, field_bytes(fields, 4)))
}

///|
/// Extract both primary and optional certificate signatures.
pub fn parse_sharing_paired_signatures(
  frame : Bytes,
) -> Result[(Bytes, Bytes?, Bytes, Bytes?), String] {
  let (kind, body) = match parse_sharing_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 3 {
    return Err("expected paired-key message")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  let primary = field_bytes(fields, 1).unwrap_or(b"")
  let optional = field_bytes(fields, 3)
  if primary.length() == 0 && optional is None {
    return Err("missing signature")
  }
  guard field_bytes(fields, 2) is Some(proof) else {
    return Err("missing secret ID hash")
  }
  Ok((primary, optional, proof, field_bytes(fields, 4)))
}

///|
/// Result: 1 = verified, 2 = failed, 3 = unable to verify. OS 4 is unknown.
pub fn sharing_paired_result(status : Int32) -> Result[Bytes, String] {
  if status < 1 || status > 3 {
    return Err("invalid paired-key status")
  }
  let body : Array[Byte] = []
  append_number_field(body, 1, status.to_uint64())
  append_number_field(body, 2, 4UL)
  Ok(sharing_frame(4, Bytes::from_array(body)))
}

///|
pub fn parse_sharing_paired_result(frame : Bytes) -> Result[Int32, String] {
  let (kind, body) = match parse_sharing_frame(frame) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  if kind != 4 {
    return Err("expected paired-key result")
  }
  let fields = match decode_fields(body) {
    Ok(v) => v
    Err(e) => return Err(e)
  }
  guard field_number(fields, 1) is Some(status) else {
    return Err("missing paired-key status")
  }
  if status < 1UL || status > 3UL {
    return Err("invalid paired-key status")
  }
  Ok(status.to_int())
}
