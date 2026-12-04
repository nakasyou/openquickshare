///|
fn dns_u16(out : Array[Byte], value : Int32) -> Unit {
  out.push((value >> 8).to_byte())
  out.push(value.to_byte())
}

///|
fn dns_u32(out : Array[Byte], value : Int32) -> Unit {
  out.push((value >> 24).to_byte())
  out.push((value >> 16).to_byte())
  out.push((value >> 8).to_byte())
  out.push(value.to_byte())
}

///|
fn dns_name(out : Array[Byte], name : String) -> Unit {
  for label in name.split(".") {
    let bytes = @utf8.encode(label)
    out.push(bytes.length().to_byte())
    for b in bytes {
      out.push(b)
    }
  }
  out.push(b'\x00')
}

///|
fn dns_record(
  out : Array[Byte],
  name : String,
  kind : Int32,
  class : Int32,
  ttl : Int32,
  data : Array[Byte],
) -> Unit {
  dns_name(out, name)
  dns_u16(out, kind)
  dns_u16(out, class)
  dns_u32(out, ttl)
  dns_u16(out, data.length())
  for b in data {
    out.push(b)
  }
}

///|
/// Produce a complete unsolicited mDNS response (PTR, SRV, TXT and A).
/// Set ttl to zero to withdraw the advertisement.
pub fn mdns_announcement(
  ad : LanAdvertisement,
  endpoint : String,
  ip : Bytes,
  port : Int32,
  ttl : Int32,
) -> Result[Bytes, String] {
  if ip.length() != 4 ||
    port < 1 ||
    port > 65535 ||
    ttl < 0 ||
    endpoint.length() != 4 {
    return Err("invalid mDNS advertisement parameters")
  }
  let service = "_FC9F5ED42C8A._tcp.local"
  let instance = "\{ad.label}.\{service}"
  let host = "oqs-\{endpoint}.local"
  let out : Array[Byte] = []
  dns_u16(out, 0)
  dns_u16(out, 0x8400)
  dns_u16(out, 0)
  dns_u16(out, 4)
  dns_u16(out, 0)
  dns_u16(out, 0)
  let ptr : Array[Byte] = []
  dns_name(ptr, instance)
  dns_record(out, service, 12, 1, ttl, ptr)
  let srv : Array[Byte] = []
  dns_u16(srv, 0)
  dns_u16(srv, 0)
  dns_u16(srv, port)
  dns_name(srv, host)
  dns_record(out, instance, 33, 0x8001, ttl, srv)
  let txt : Array[Byte] = []
  let entry = @utf8.encode("n=" + ad.endpoint_info)
  if entry.length() > 255 {
    return Err("mDNS TXT entry too long")
  }
  txt.push(entry.length().to_byte())
  for b in entry {
    txt.push(b)
  }
  dns_record(out, instance, 16, 0x8001, ttl, txt)
  let addr : Array[Byte] = []
  for b in ip {
    addr.push(b)
  }
  dns_record(out, host, 1, 0x8001, ttl, addr)
  Ok(Bytes::from_array(out))
}
