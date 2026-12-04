///|
/// IPv4 Quick Share service discovered through Avahi.
pub(all) struct LanPeer {
  endpoint : String
  name : String
  address : String
  port : Int32
  endpoint_info : Bytes
  interface_name : String
}

///|
/// Parse one resolved `avahi-browse --parsable` output line.
pub fn parse_avahi_peer(line : String) -> LanPeer? {
  let parts : Array[String] = []
  for part in line.split(";") {
    parts.push(part.to_owned())
  }
  if parts.length() < 10 ||
    parts[0] != "=" ||
    parts[2] != "IPv4" ||
    parts[4] != "_FC9F5ED42C8A._tcp" {
    return None
  }
  let endpoint_bytes = match @core.lan_endpoint_id(parts[3][:]) {
    Ok(v) => v
    Err(_) => return None
  }
  let endpoint = @utf8.decode(endpoint_bytes) catch { _ => return None }
  let port = @string.parse_int(parts[8]) catch { _ => return None }
  if port < 1 || port > 65535 {
    return None
  }
  let mut info = b""
  for item in parts[9].split("\"") {
    if item is [.. "n=", .. rest] {
      info = match @core.lan_endpoint_info(rest) {
        Ok(v) => v
        Err(_) => return None
      }
    }
  }
  if info.length() < 17 {
    return None
  }
  let name = if info.length() >= 18 && (info[0].to_int() & 0x10) == 0 {
    let end = 18 + info[17].to_int()
    if end > info.length() {
      return None
    }
    let name_bytes = info[18:end]
    @utf8.decode(name_bytes) catch {
      _ => ""
    }
  } else {
    ""
  }
  Some({
    endpoint,
    name,
    address: parts[7],
    port,
    endpoint_info: info,
    interface_name: parts[1],
  })
}

///|
/// Discover currently advertised IPv4 peers using the local Avahi daemon.
pub async fn scan_lan(log~ : (String) -> Unit = _ => ()) -> Array[LanPeer] {
  scan_avahi(log~)
}

///|
/// Resolve the first IPv4 advertisement for this endpoint.
pub async fn resolve_lan_endpoint(
  endpoint : String,
  log~ : (String) -> Unit = _ => (),
) -> LanPeer {
  let peers = scan_avahi(endpoint=Some(endpoint), log~)
  match peers {
    [peer] => peer
    _ => raise TransportError("LAN receiver not found: \{endpoint}")
  }
}

///|
async fn scan_avahi(
  endpoint~ : String? = None,
  log~ : (String) -> Unit,
) -> Array[LanPeer] {
  log("Running: avahi-browse -r -t -p _FC9F5ED42C8A._tcp (timeout=10s)")
  browse_avahi(
    "avahi-browse",
    ["-r", "-t", "-p", "_FC9F5ED42C8A._tcp"],
    endpoint,
    10000,
    log,
  )
}

///|
async fn browse_avahi(
  command : String,
  args : ArrayView[String],
  endpoint : String?,
  timeout : Int32,
  log : (String) -> Unit,
) -> Array[LanPeer] {
  let peers : Array[LanPeer] = []
  let status = @async.with_timeout_opt(timeout, () => {
    let (output, stdout) = @process.read_from_process()
    defer output.close()
    defer stdout.close()
    let (errors, stderr) = @process.read_from_process()
    defer errors.close()
    defer stderr.close()
    @async.with_task_group() <| group => {
      let process = @process.spawn(
        group,
        command,
        args,
        stdout~,
        stderr~,
        cancel_handler=@process.hard_cancel(),
        no_wait=true,
      )
      let diagnostics = group.spawn(() => {
        while errors.read_until("\n") is Some(line) {
          log("avahi-browse stderr: " + line)
        }
      })
      while output.read_until("\n") is Some(line) {
        if line.trim().length() == 0 {
          continue
        }
        log("Avahi: " + line)
        guard parse_avahi_peer(line) is Some(peer) else {
          log("Ignored Avahi event: not a valid resolved Quick Share IPv4 peer")
          continue
        }
        guard endpoint is None || endpoint == Some(peer.endpoint) else {
          continue
        }
        if peers.any(previous => {
            previous.endpoint == peer.endpoint &&
            previous.address == peer.address &&
            previous.port == peer.port
          }) {
          continue
        }
        log(
          "Resolved peer: endpoint=\{peer.endpoint}, name=\{peer.name}, address=\{peer.address}:\{peer.port}, interface=\{peer.interface_name}",
        )
        peers.push(peer)
        if endpoint is Some(_) {
          group.return_immediately(None)
        }
      }
      diagnostics.wait()
      Some(process.wait())
    }
  })
  match status {
    None => {
      log("Avahi LAN discovery timed out after \{timeout} ms")
      if peers.is_empty() {
        raise TransportError("Wi-Fi discovery timed out")
      }
    }
    Some(Some(code)) => {
      log("avahi-browse exited with status \{code}")
      if code != 0 {
        raise TransportError("avahi-browse failed (exit \{code})")
      }
    }
    Some(None) => ()
  }
  log("LAN discovery complete: \{peers.length()} unique peer(s)")
  peers
}

///|
/// Select an endpoint only if it identifies one resolved peer.
pub fn find_unique_endpoint(
  peers : Array[LanPeer],
  endpoint : String,
) -> Result[LanPeer, String] {
  let mut match_peer : LanPeer? = None
  for peer in peers {
    if peer.endpoint == endpoint {
      if match_peer is Some(_) {
        return Err("ambiguous LAN endpoint")
      }
      match_peer = Some(peer)
    }
  }
  match match_peer {
    Some(peer) => Ok(peer)
    None => Err("LAN receiver not found")
  }
}
