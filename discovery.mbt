///|
/// A Quick Share DNS-SD service identity and TXT record.
pub(all) struct LanAdvertisement {
  label : String
  endpoint_info : String
}

///|
/// Construct the service label and URL-safe TXT endpoint info.
pub fn lan_advertisement(
  endpoint : Bytes,
  name : Bytes,
  nonce : Bytes,
) -> Result[LanAdvertisement, String] {
  if endpoint.length() != 4 ||
    name.length() < 1 ||
    name.length() > 32 ||
    nonce.length() != 16 {
    return Err("invalid endpoint ID, name or nonce")
  }
  for b in endpoint {
    if !((b >= b'A' && b <= b'Z') || (b >= b'0' && b <= b'9')) {
      return Err("invalid endpoint ID")
    }
  }
  let label : Array[Byte] = [b'\x23']
  for b in endpoint {
    label.push(b)
  }
  label.push(b'\xfc')
  label.push(b'\x9f')
  label.push(b'\x5e')
  label.push(b'\x00')
  label.push(b'\x00')
  let info : Array[Byte] = [b'\x22']
  for b in nonce {
    info.push(b)
  }
  info.push(name.length().to_byte())
  for b in name {
    info.push(b)
  }
  let label_bytes = Bytes::from_array(label)
  let info_bytes = Bytes::from_array(info)
  Ok({
    label: @base64.encode(label_bytes[:], kind=Url, padding=false),
    endpoint_info: @base64.encode(info_bytes[:], kind=Url, padding=false),
  })
}

///|
/// Decode and validate a Quick Share mDNS instance label.
pub fn lan_endpoint_id(label : StringView) -> Result[Bytes, String] {
  let raw = @base64.decode(label, kind=Url) catch {
    _ => return Err("invalid endpoint label")
  }
  if raw.length() < 10 ||
    raw[5] != b'\xfc' ||
    raw[6] != b'\x9f' ||
    raw[7] != b'\x5e' {
    return Err("not a Quick Share service")
  }
  Ok(copy_range(raw, 1, 5))
}

///|
/// Decode a service TXT endpoint-info value.
pub fn lan_endpoint_info(value : StringView) -> Result[Bytes, String] {
  let raw = @base64.decode(value, kind=Url) catch {
    _ => return Err("invalid endpoint info")
  }
  if raw.length() < 17 ||
    (
      (raw[0].to_int() & 0x10) == 0 &&
      raw.length() >= 18 &&
      raw.length() < 18 + raw[17].to_int()
    ) {
    return Err("truncated endpoint info")
  }
  Ok(raw)
}
