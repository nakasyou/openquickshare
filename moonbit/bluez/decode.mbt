///|
/// D-Bus values needed by BlueZ's ObjectManager and property signals.
pub(all) enum Value {
  ByteValue(Byte)
  BoolValue(Bool)
  NumberValue(UInt64)
  StringValue(String)
  ArrayValue(Array[Value])
  StructValue(Array[Value])
  VariantValue(String, Value)
}

///|
priv enum SignatureType {
  Basic(Byte)
  ArrayType(SignatureType)
  StructType(Array[SignatureType])
  VariantType
}

///|
priv struct SignatureCursor {
  bytes : Bytes
  mut pos : Int32
}

///|
fn SignatureCursor::one(
  self : SignatureCursor,
  depth : Int32,
) -> SignatureType raise BusError {
  if depth > 32 || self.pos >= self.bytes.length() {
    raise BusError("invalid D-Bus signature")
  }
  let c = self.bytes[self.pos]
  self.pos += 1
  match c {
    b'a' => ArrayType(self.one(depth + 1))
    b'v' => VariantType
    b'(' | b'{' => {
      let end = if c == b'(' { b')' } else { b'}' }
      let fields : Array[SignatureType] = []
      while self.pos < self.bytes.length() && self.bytes[self.pos] != end {
        fields.push(self.one(depth + 1))
      }
      if self.pos >= self.bytes.length() || fields.is_empty() {
        raise BusError("invalid D-Bus struct")
      }
      self.pos += 1
      StructType(fields)
    }
    b'y'
    | b'b'
    | b'n'
    | b'q'
    | b'i'
    | b'u'
    | b'x'
    | b't'
    | b'd'
    | b'h'
    | b's'
    | b'o'
    | b'g' => Basic(c)
    _ => raise BusError("unsupported D-Bus signature")
  }
}

///|
priv struct Cursor {
  bytes : Bytes
  mut pos : Int32
}

///|
fn Cursor::align(self : Cursor, alignment : Int32) -> Unit raise BusError {
  self.pos = (self.pos + alignment - 1) & -alignment
  if self.pos > self.bytes.length() {
    raise BusError("truncated D-Bus alignment")
  }
}

///|
fn Cursor::octet(self : Cursor) -> Byte raise BusError {
  if self.pos >= self.bytes.length() {
    raise BusError("truncated D-Bus byte")
  }
  let value = self.bytes[self.pos]
  self.pos += 1
  value
}

///|
fn Cursor::number(self : Cursor, size : Int32) -> UInt64 raise BusError {
  self.align(size)
  if size > self.bytes.length() - self.pos {
    raise BusError("truncated D-Bus number")
  }
  let mut value = 0UL
  for i = 0; i < size; i = i + 1 {
    value = value | (self.bytes[self.pos + i].to_uint64() << (8 * i))
  }
  self.pos += size
  value
}

///|
fn Cursor::text(self : Cursor, signature : Bool) -> String raise BusError {
  let length = if signature {
    self.octet().to_int()
  } else {
    let n = self.number(4)
    if n > 16777216UL {
      raise BusError("D-Bus string too long")
    }
    n.to_int()
  }
  if length >= self.bytes.length() - self.pos {
    raise BusError("truncated D-Bus string")
  }
  let text = @utf8.decode(self.bytes[self.pos:self.pos + length]) catch {
    _ => raise BusError("invalid D-Bus UTF-8")
  }
  self.pos += length
  if self.octet() != b'\x00' {
    raise BusError("invalid D-Bus string terminator")
  }
  text
}

///|
fn signature_alignment(sig : SignatureType) -> Int32 {
  match sig {
    Basic(b'y') | Basic(b'g') | VariantType => 1
    Basic(b'n') | Basic(b'q') => 2
    Basic(b'x') | Basic(b't') | Basic(b'd') | StructType(_) => 8
    _ => 4
  }
}

///|
fn Cursor::value(
  self : Cursor,
  sig : SignatureType,
  depth : Int32,
) -> Value raise BusError {
  if depth > 32 {
    raise BusError("D-Bus nesting too deep")
  }
  match sig {
    Basic(b'y') => ByteValue(self.octet())
    Basic(b'b') => {
      let value = self.number(4)
      if value > 1UL {
        raise BusError("invalid D-Bus boolean")
      }
      BoolValue(value == 1UL)
    }
    Basic(b'n') | Basic(b'q') => NumberValue(self.number(2))
    Basic(b'i') | Basic(b'u') | Basic(b'h') => NumberValue(self.number(4))
    Basic(b'x') | Basic(b't') | Basic(b'd') => NumberValue(self.number(8))
    Basic(b's') | Basic(b'o') => StringValue(self.text(false))
    Basic(b'g') => StringValue(self.text(true))
    Basic(_) => raise BusError("unsupported D-Bus value")
    VariantType => {
      let text = self.text(true)
      let cursor : SignatureCursor = { bytes: @utf8.encode(text), pos: 0, }
      let inner = cursor.one(depth + 1)
      if cursor.pos != cursor.bytes.length() {
        raise BusError("invalid D-Bus variant signature")
      }
      VariantValue(text, self.value(inner, depth + 1))
    }
    StructType(fields) => {
      self.align(8)
      let values : Array[Value] = []
      for field in fields {
        values.push(self.value(field, depth + 1))
      }
      StructValue(values)
    }
    ArrayType(element) => {
      let size = self.number(4)
      self.align(signature_alignment(element))
      if size > (self.bytes.length() - self.pos).to_uint64() {
        raise BusError("truncated D-Bus array")
      }
      let end = self.pos + size.to_int()
      let values : Array[Value] = []
      while self.pos < end {
        let before = self.pos
        values.push(self.value(element, depth + 1))
        if self.pos <= before || self.pos > end {
          raise BusError("invalid D-Bus array length")
        }
      }
      ArrayValue(values)
    }
  }
}

///|
/// Decode a little-endian D-Bus message body against its complete signature.
pub fn decode_values(
  body : Bytes,
  signature : String,
) -> Result[Array[Value], String] {
  try {
    let parser : SignatureCursor = { bytes: @utf8.encode(signature), pos: 0, }
    let cursor : Cursor = { bytes: body, pos: 0, }
    let values : Array[Value] = []
    while parser.pos < parser.bytes.length() {
      values.push(cursor.value(parser.one(0), 0))
    }
    if cursor.pos != body.length() {
      raise BusError("trailing D-Bus data")
    }
    Ok(values)
  } catch {
    BusError(e) => Err(e)
  }
}
