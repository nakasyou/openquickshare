///|
/// Encode a single uncompressed gRPC message.
pub fn grpc_frame(message : Bytes) -> Result[Bytes, String] {
  if message.length() > 16777216 {
    return Err("gRPC message too large")
  }
  let out : Array[Byte] = [b'\x00']
  dns_u32(out, message.length())
  for b in message {
    out.push(b)
  }
  Ok(Bytes::from_array(out))
}

///|
/// Decode a unary gRPC response, requiring exactly one uncompressed message.
pub fn grpc_unframe(data : Bytes) -> Result[Bytes, String] {
  if data.length() < 5 || data[0] != b'\x00' {
    return Err("invalid or compressed gRPC response")
  }
  let len = (data[1].to_uint() << 24) |
    (data[2].to_uint() << 16) |
    (data[3].to_uint() << 8) |
    data[4].to_uint()
  if len > 16777216U || len != (data.length() - 5).reinterpret_as_uint() {
    return Err("invalid gRPC response length")
  }
  Ok(copy_range(data, 5, data.length()))
}
