///|
#borrow(bytes)
extern "C" fn open_direct_secret(bytes : Bytes, length : Int32) -> Int32 = "oqs_secret_open"

///|
extern "C" fn direct_secret_pid() -> Int32 = "oqs_secret_pid"

///|
extern "C" fn close_direct_secret(fd : Int32) -> Unit = "oqs_secret_close"

///|
/// A uniquely identified NetworkManager Wi-Fi Direct peer.
#derive(Eq, Debug)
pub(all) struct WifiDirectPeer {
  device : String
  path : String
  address : String
}

///|
async fn networkmanager_property(
  path : String,
  interface : String,
  property : String,
) -> Json {
  let (status, output, _) = @process.collect_output("busctl", [
    "--system", "--json=short", "get-property", "org.freedesktop.NetworkManager",
    path, interface, property,
  ])
  if status != 0 {
    raise TransportError("NetworkManager property lookup failed")
  }
  @json.parse(output.text()) catch {
    _ => raise TransportError("invalid NetworkManager response")
  }
}

///|
fn valid_p2p_address(address : String) -> Bool {
  let raw = @utf8.encode(address)
  if raw.length() != 17 {
    return false
  }
  for i = 0; i < 17; i = i + 1 {
    let c = raw[i].to_int()
    if i % 3 == 2 {
      if c != 58 {
        return false
      }
    } else if !((c >= 48 && c <= 57) ||
      (c >= 65 && c <= 70) ||
      (c >= 97 && c <= 102)) {
      return false
    }
  }
  true
}

///|
/// Match by the exact name sent over the encrypted channel. A duplicate match
/// is ambiguous, even if one happens to have a stronger radio signal.
pub fn select_wifi_direct_peer(
  peers : Array[(String, String)],
  expected : String,
) -> Result[String?, String] {
  if expected == "" {
    return Err("missing Wi-Fi Direct device name")
  }
  let mut address = None
  for (name, mac) in peers {
    if name != expected || !valid_p2p_address(mac) {
      continue
    }
    match address {
      None => address = Some(mac)
      Some(previous) if previous == mac => ()
      Some(_) => return Err("ambiguous Wi-Fi Direct device name")
    }
  }
  Ok(address)
}

///|
/// Find a peer without modifying the current Wi-Fi connection or its routes.
/// Connection establishment is deliberately separate from discovery.
pub async fn find_wifi_direct_peer(
  expected : String,
  timeout_ms~ : Int32 = 12000,
) -> WifiDirectPeer? {
  if expected == "" || timeout_ms < 1 || timeout_ms > 30000 {
    raise TransportError("invalid Wi-Fi Direct discovery request")
  }
  let (status, output, _) = @process.collect_output("nmcli", [
    "-t", "-f", "DEVICE,TYPE", "device", "status",
  ])
  if status != 0 {
    raise TransportError("NetworkManager is unavailable")
  }
  let mut device = ""
  for line in output.text().split("\n") {
    let parts : Array[String] = []
    for part in line.split(":") {
      parts.push(part.to_owned())
    }
    if parts.length() == 2 && parts[1] == "wifi-p2p" {
      if device != "" {
        raise TransportError("multiple Wi-Fi Direct adapters")
      }
      device = parts[0]
    }
  }
  if device == "" {
    return None
  }
  let (path_status, path_out, _) = @process.collect_output("nmcli", [
    "-g", "GENERAL.DBUS-PATH", "device", "show", device,
  ])
  if path_status != 0 {
    raise TransportError("Wi-Fi Direct adapter lookup failed")
  }
  let path = path_out.text().trim().to_owned()
  if !path.has_prefix("/org/freedesktop/NetworkManager/Devices/") {
    raise TransportError("invalid Wi-Fi Direct adapter path")
  }
  let (start_status, _, _) = @process.collect_output("busctl", [
    "--system", "call", "org.freedesktop.NetworkManager", path, "org.freedesktop.NetworkManager.Device.WifiP2P",
    "StartFind", "a{sv}", "1", "timeout", "i", "15",
  ])
  if start_status != 0 {
    raise TransportError("Wi-Fi Direct discovery could not start")
  }
  @async.with_task_group() <| group => {
    group.add_defer(() => {
      @async.protect_from_cancel(() => {
        ignore(
          @process.collect_output("busctl", [
            "--system", "call", "org.freedesktop.NetworkManager", path, "org.freedesktop.NetworkManager.Device.WifiP2P",
            "StopFind",
          ]),
        )
      })
    })
    let mut elapsed = 0
    while elapsed < timeout_ms {
      let json = networkmanager_property(
        path, "org.freedesktop.NetworkManager.Device.WifiP2P", "Peers",
      )
      guard json is { "type": String("ao"), "data": Array(entries), .. } else {
        raise TransportError("invalid Wi-Fi Direct peer list")
      }
      let peers : Array[(String, String)] = []
      for entry in entries {
        guard entry is String(peer_path) &&
          peer_path.has_prefix("/org/freedesktop/NetworkManager/WifiP2PPeer/") else {
          continue
        }
        let name = networkmanager_property(
          peer_path, "org.freedesktop.NetworkManager.WifiP2PPeer", "Name",
        ) catch {
          err if @async.is_being_cancelled() => raise err
          _ => continue
        }
        let address = networkmanager_property(
          peer_path, "org.freedesktop.NetworkManager.WifiP2PPeer", "HwAddress",
        ) catch {
          err if @async.is_being_cancelled() => raise err
          _ => continue
        }
        guard name is { "data": String(value), .. } &&
          address is { "data": String(mac), .. } else {
          continue
        }
        peers.push((value, mac))
      }
      let selected = match select_wifi_direct_peer(peers, expected) {
        Ok(value) => value
        Err(e) => raise TransportError(e)
      }
      if selected is Some(address) {
        return Some({ device, path, address, })
      }
      @async.sleep(500)
      elapsed += 500
    }
    None
  }
}

///|
/// Check whether the installed NetworkManager client can represent a peer's
/// fixed WPS PIN without creating or changing any connection profiles.
pub async fn wifi_direct_supports_fixed_pin() -> Bool {
  let (status, _, _) = @process.collect_output("nmcli", [
    "--offline", "connection", "add", "type", "wifi-p2p", "con-name", "oqs-capability-check",
    "wifi-p2p.peer", "02:11:22:33:44:55", "wifi-p2p.wps-method", "pin", "wifi-p2p.wps-pin",
    "12345670",
  ])
  status == 0
}

///|
/// Find an idle ordinary Wi-Fi interface. Never take a connected adapter away
/// from its current network, because that can also tear down the user's VPN.
pub async fn available_direct_wifi_interface() -> String? {
  let (status, output, _) = @process.collect_output(
    "nmcli",
    ["-t", "--escape", "no", "-f", "DEVICE,TYPE,STATE", "device", "status"],
    extra_env={ "LC_ALL": "C" },
  )
  if status != 0 {
    return None
  }
  parse_available_direct_wifi_interface(output.text())
}

///|
fn parse_available_direct_wifi_interface(output : String) -> String? {
  let mut found : String? = None
  for line in output.split("\n") {
    let parts : Array[String] = []
    for item in line.split(":") {
      parts.push(item.to_owned())
    }
    if parts.length() != 3 || parts[1] != "wifi" || parts[2] != "disconnected" {
      continue
    }
    if found is Some(_) {
      return None
    }
    found = Some(parts[0])
  }
  found
}

///|
/// Temporary NetworkManager connection owned by one upgrade session.
pub struct DirectWifiConnection {
  profile : String
  device : String
}

///|
/// Delete only the unique profile created by this session. NetworkManager
/// deactivates it before deleting it; existing connections are unaffected.
pub async fn DirectWifiConnection::close(self : DirectWifiConnection) -> Unit {
  ignore(
    @process.collect_output("nmcli", [
      "connection",
      "delete",
      "id",
      self.profile,
    ]),
  )
}

///|
fn route_uses_device(output : String, expected : String) -> Bool {
  let words : Array[String] = []
  for line in output.split("\n") {
    for word in line.split(" ") {
      if !word.is_empty() {
        words.push(word.to_owned())
      }
    }
  }
  for i = 0; i + 1 < words.length(); i = i + 1 {
    if words[i] == "dev" {
      return words[i + 1] == expected
    }
  }
  false
}

///|
/// Confirm that the peer gateway resolves through the temporary adapter.
pub async fn DirectWifiConnection::routes_to(
  self : DirectWifiConnection,
  gateway : String,
) -> Bool {
  let (status, output, _) = @process.collect_output("ip", [
    "-4", "route", "get", gateway,
  ])
  status == 0 && route_uses_device(output.text(), self.device)
}

///|
/// Join an Android-hosted Direct group using an idle adapter. Passwords are
/// passed via an anonymous memory file, never as argv or in logs. The profile has no
/// default route and is removed when the caller closes it.
pub async fn join_direct_wifi(
  path : @core.DirectUpgradePath,
) -> DirectWifiConnection? {
  if path.connection_kind() != "ssid-password" {
    return None
  }
  let iface = available_direct_wifi_interface()
  guard iface is Some(device) else { return None }
  let random = @seed.bytes(12, @random.source) catch { _ => return None }
  let suffix : Array[String] = []
  for b in random {
    suffix.push(b.to_int().to_string(radix=16))
  }
  let profile = "oqs-direct-" + suffix.join("")
  let secret_bytes = @utf8.encode(
    "802-11-wireless-security.psk:" + path.password() + "\n",
  )
  let secret_fd = open_direct_secret(secret_bytes, secret_bytes.length())
  if secret_fd < 0 {
    return None
  }
  let secret_path = "/proc/\{direct_secret_pid()}/fd/\{secret_fd}"
  @async.with_task_group() <| group => {
    group.add_defer(() => close_direct_secret(secret_fd))
    let connection : DirectWifiConnection = { profile, device, }
    let mut keep = false
    group.add_defer(() => {
      if !keep {
        @async.protect_from_cancel(() => connection.close())
      }
    })
    let args = [
      "connection",
      "add",
      "type",
      "wifi",
      "ifname",
      device,
      "con-name",
      profile,
      "save",
      "no",
      "ssid",
      path.ssid(),
      "wifi.hidden",
      "yes",
      "wifi.cloned-mac-address",
      "random",
      "wifi-sec.key-mgmt",
      "wpa-psk",
      "connection.autoconnect",
      "no",
      "ipv4.method",
      "auto",
      "ipv4.never-default",
      "yes",
      "ipv4.ignore-auto-dns",
      "yes",
      "ipv6.method",
      "disabled",
    ]
    let frequency = path.frequency()
    if frequency >= 2412 && frequency <= 2472 && (frequency - 2407) % 5 == 0 {
      args.push("wifi.band")
      args.push("bg")
      args.push("wifi.channel")
      args.push(((frequency - 2407) / 5).to_string())
    } else if frequency >= 5180 && frequency <= 5885 && frequency % 5 == 0 {
      args.push("wifi.band")
      args.push("a")
      args.push("wifi.channel")
      args.push(((frequency - 5000) / 5).to_string())
    }
    let (created, _, _) = @process.collect_output("nmcli", args)
    if created != 0 {
      return None
    }
    let (activated, _, activation_error) = @async.with_timeout(25000, () => {
      @process.collect_output("nmcli", [
        "--wait", "20", "connection", "up", "id", profile, "ifname", device, "passwd-file",
        secret_path,
      ])
    }) catch {
      err if @async.is_being_cancelled() => raise err
      _ => return None
    }
    if activated != 0 {
      println(
        "[Bandwidth upgrade] Wi-Fi Direct activation failed: \{activation_error.text()}",
      )
      return None
    }
    keep = true
    Some(connection)
  }
}
