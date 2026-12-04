///|
extern "C" fn bind_mdns(fd : Int32) -> Int32 = "oqs_bind_mdns"

///|
/// Find IPv4 addresses on physical network interfaces, excluding VPNs and bridges.
pub async fn physical_ipv4_addresses() -> Array[String] {
  let (status, output, errors) = @process.collect_output("ip", [
    "-o", "-4", "addr", "show", "scope", "global",
  ])
  if status != 0 {
    raise TransportError("ip address lookup failed: \{errors.text()}")
  }
  let addresses : Array[String] = []
  for line in output.text().split("\n") {
    let columns : Array[String] = []
    for part in line.split(" ") {
      if !part.is_empty() {
        columns.push(part.to_owned())
      }
    }
    if columns.length() >= 4 &&
      columns[2] == "inet" &&
      @fs.exists("/sys/class/net/\{columns[1]}/device") {
      for part in columns[3].split("/") {
        addresses.push(part.to_owned())
        break
      }
    }
  }
  addresses
}

///|
fn ipv4_bytes(ip : String) -> Bytes? {
  let bytes : Array[Byte] = []
  for part in ip.split(".") {
    let octet = @string.parse_int(part) catch { _ => return None }
    if octet < 0 || octet > 255 {
      return None
    }
    bytes.push(octet.to_byte())
  }
  if bytes.length() != 4 {
    return None
  }
  Some(Bytes::from_array(bytes))
}

///|
fn quickshare_query(packet : BytesView) -> Bool {
  if packet.length() < 12 || (packet[2].to_int() & 128) != 0 {
    return false
  }
  let needle = b"_fc9f5ed42c8a"
  for i = 0; i + needle.length() <= packet.length(); i = i + 1 {
    let mut matches = true
    for j = 0; j < needle.length(); j = j + 1 {
      let mut c = packet[i + j].to_int()
      if c >= 65 && c <= 90 {
        c += 32
      }
      if c != needle[j].to_int() {
        matches = false
        break
      }
    }
    if matches {
      return true
    }
  }
  false
}

///|
/// Advertise until cancelled using multicast DNS on one IPv4 interface.
/// This does not depend on Avahi allowing service publication.
pub async fn advertise_mdns(
  ip : String,
  port : Int32,
  endpoint : String,
  ad : @core.LanAdvertisement,
) -> Unit {
  guard ipv4_bytes(ip) is Some(raw_ip) else {
    raise TransportError("invalid interface IPv4 address")
  }
  let packet = match @core.mdns_announcement(ad, endpoint, raw_ip, port, 120) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  let goodbye = match @core.mdns_announcement(ad, endpoint, raw_ip, port, 0) {
    Ok(v) => v
    Err(e) => raise TransportError(e)
  }
  let group_addr = @socket.Addr::parse("224.0.0.251:5353")
  let interface_addr = @socket.Addr::parse("\{ip}:0")
  let udp = @socket.UdpServer::multicast(group_addr, interface_addr~)
  defer udp.close()
  let sender = @socket.UdpClient(group_addr)
  defer sender.close()
  if bind_mdns(sender.fd()) != 0 {
    raise TransportError("failed to bind mDNS port 5353")
  }
  sender.set_multicast_interface(interface_addr)
  sender.set_multicast_ttl(255)
  @async.with_task_group() <| group => {
    group.add_defer(() => @async.protect_from_cancel(() => sender.send(goodbye)))
    group.spawn_bg(no_wait=true) <| () => {
      sender.send(packet)
      @async.sleep(1000)
      for ;; {
        sender.send(packet)
        @async.sleep(60000)
      }
    }
    let buf = FixedArray::make(9000, b'\x00')
    for ;; {
      let (n, _) = udp.recvfrom(buf)
      if quickshare_query(buf.unsafe_reinterpret_as_bytes()[:n]) {
        sender.send(packet)
      }
    }
  }
}
