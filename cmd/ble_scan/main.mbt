///|
async fn main {
  let args = @argparse.Command(
    "oqs-ble-scan",
    about="Discover nearby Quick Share BLE advertisements.",
    options=[OptionArg("timeout")],
  ).parse()
  let timeout = match args.values {
    { "timeout": [value], .. } =>
      match @core.parse_timeout_seconds(value) {
        Ok(ms) if ms <= 120000 => ms
        _ => fail("scan timeout must be between 0.001 and 120 seconds")
      }
    _ => 10000
  }
  let path = @env.get_env_var("OQS_WINDOWS_EXE").unwrap_or("")
  let trust = if path != "" || @env.get_env_var("OQS_CLIENT_ID") is Some(_) {
    try {
      let client = @gapi.configured_client(path)
      Some(@gapi.load_trust(client))
    } catch {
      err if @async.is_cancellation_error(err) => raise err
      _ => {
        println(
          "[BLE discovery] Account certificates unavailable; ownership is unknown",
        )
        None
      }
    }
  } else {
    None
  }
  let peers = @bluez.scan_ble(
    timeout,
    on_peer=peer => {
      let now = @env.now() / 1000UL
      let identity = match trust {
        Some(value) => value.advertised_identity(peer.endpoint_info, now)
        None => None
      }
      let ownership = if identity is Some(_) {
        "same-account-candidate"
      } else {
        "unknown"
      }
      let mut display_name = peer.name
      let mut group = ""
      if identity is Some((index, name)) {
        if name != "" {
          display_name = name
        }
        match @core.ble_endpoint_id(peer.service_data) {
          Some(endpoint) => {
            let parts : Array[String] = []
            for byte in endpoint {
              parts.push(byte.to_int().to_string(radix=16))
            }
            group = "\{index}:" + parts.join("-")
          }
          None => ()
        }
      }
      println(
        "[BLE discovery] Device \{peer.address}: ownership=\{ownership} (requires connection verification)",
      )
      println(
        "\{peer.address}\t\{display_name}\t\{peer.service_data.length()} bytes\t-\t\{ownership}\t\{group}",
      )
    },
    log=message => println("[BLE discovery] " + message),
  ) catch {
    err if @async.is_cancellation_error(err) => raise err
    err => {
      println("[BLE discovery] Search failed: \{err}")
      raise err
    }
  }
  if peers.is_empty() {
    println("No Quick Share BLE advertisements found.")
  }
}
