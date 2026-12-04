///|
/// Minimal protobuf wire reader used by the Nearby protocol.
priv struct ProtoField {
  number : Int32
  wire : Int32
  number_value : UInt64
  bytes_value : Bytes
}

///|
fn read_varint(data : Bytes, start : Int32) -> Result[(UInt64, Int32), String] {
  let mut value : UInt64 = 0UL
  let mut pos = start
  let mut shift = 0
  while shift < 70 && pos < data.length() {
    let byte = data[pos].to_uint64()
    if shift == 63 && byte > 1UL {
      return Err("protobuf varint overflow")
    }
    value = value | ((byte & 127UL) << shift)
    pos += 1
    if (byte & 128UL) == 0UL {
      return Ok((value, pos))
    }
    shift += 7
  }
  Err("truncated or oversized protobuf varint")
}

///|
fn decode_fields(data : Bytes) -> Result[Array[ProtoField], String] {
  let fields : Array[ProtoField] = []
  let mut pos = 0
  while pos < data.length() {
    let (tag, next) = match read_varint(data, pos) {
      Ok(v) => v
      Err(e) => return Err(e)
    }
    pos = next
    let number = (tag >> 3).to_int()
    let wire = (tag & 7UL).to_int()
    if number <= 0 || tag >> 3 > 536870911UL {
      return Err("invalid protobuf field number")
    }
    let mut number_value = 0UL
    let mut bytes_value = b""
    if wire == 0 {
      let (v, next) = match read_varint(data, pos) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      number_value = v
      pos = next
    } else if wire == 2 {
      let (length, next) = match read_varint(data, pos) {
        Ok(v) => v
        Err(e) => return Err(e)
      }
      pos = next
      if length > (data.length() - pos).to_uint64() {
        return Err("truncated protobuf field")
      }
      let end = pos + length.to_int()
      bytes_value = copy_range(data, pos, end)
      pos = end
    } else if wire == 1 || wire == 5 {
      let size = if wire == 1 { 8 } else { 4 }
      if size > data.length() - pos {
        return Err("truncated protobuf fixed field")
      }
      bytes_value = copy_range(data, pos, pos + size)
      pos += size
    } else {
      return Err("unsupported protobuf wire type")
    }
    fields.push(ProtoField::{ number, wire, number_value, bytes_value, })
  }
  Ok(fields)
}

///|
fn field_bytes(fields : Array[ProtoField], number : Int32) -> Bytes? {
  let mut result = None
  for f in fields {
    if f.number == number && f.wire == 2 {
      result = Some(f.bytes_value)
    }
  }
  result
}

///|
fn field_number(fields : Array[ProtoField], number : Int32) -> UInt64? {
  let mut result = None
  for f in fields {
    if f.number == number && f.wire == 0 {
      result = Some(f.number_value)
    }
  }
  result
}

///|
fn append_varint(out : Array[Byte], input : UInt64) -> Unit {
  let mut value = input
  while value >= 128UL {
    out.push(((value & 127UL) | 128UL).to_byte())
    value = value >> 7
  }
  out.push(value.to_byte())
}

///|
fn append_bytes_field(out : Array[Byte], number : Int32, value : Bytes) -> Unit {
  append_varint(out, (number * 8 + 2).to_uint64())
  append_varint(out, value.length().to_uint64())
  for b in value {
    out.push(b)
  }
}
