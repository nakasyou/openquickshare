///|
fn hex_bytes(bytes : Bytes) -> String {
  let parts : Array[String] = []
  for byte in bytes {
    parts.push(byte.to_int().to_string(radix=16))
  }
  parts.join("-")
}

///|
fn safe_field(value : String) -> String {
  value
  .replace(old="\t", new=" ")
  .replace(old="\r", new=" ")
  .replace(old="\n", new=" ")
}

///|
fn emit_peer(
  medium : String,
  id : String,
  name : String,
  endpoint : Bytes?,
  info : Bytes,
  trust : @gapi.TrustContext?,
) -> Unit {
  let identity = match trust {
    Some(value) => value.advertised_identity(info, @env.now() / 1000UL)
    None => None
  }
  let mut display_name = name
  let mut group = "-"
  if endpoint is Some(value) {
    if info.length() >= 17 {
      group = "ad:" + hex_bytes(value) + ":" + hex_bytes(info[1:17].to_owned())
    }
  }
  if identity is Some((index, certificate_name)) {
    if certificate_name != "" {
      display_name = certificate_name
    }
    if endpoint is Some(value) {
      group = "cert:\{index}:" + hex_bytes(value)
    }
  }
  let owner = if identity is Some(_) {
    "same-account-candidate"
  } else {
    "unknown"
  }
  println(
    "OQS_DEVICE\t\{medium}\t\{id}\t\{safe_field(display_name)}\t\{owner}\t\{group}",
  )
}

///|
async fn main {
  let path = @env.get_env_var("OQS_WINDOWS_EXE").unwrap_or("")
  let trust = if path != "" || @env.get_env_var("OQS_CLIENT_ID") is Some(_) {
    try {
      let client = @gapi.configured_client(path)
      Some(@gapi.load_trust(client))
    } catch {
      err if @async.is_cancellation_error(err) => raise err
      _ => {
        println("[Find] Account certificates unavailable; identity is unknown")
        None
      }
    }
  } else {
    None
  }
  println("[Find] Searching LAN and Bluetooth concurrently")
  @async.with_task_group() <| group => {
    group.spawn_bg() <| () => {
      try {
        let peers = @lan.scan_lan(log=message => {
          println("[LAN discovery] " + message)
        })
        for peer in peers {
          emit_peer(
            "lan",
            peer.endpoint,
            peer.name,
            Some(@utf8.encode(peer.endpoint)),
            peer.endpoint_info,
            trust,
          )
        }
      } catch {
        err if @async.is_cancellation_error(err) => raise err
        err => println("[Find] LAN search failed: \{err}")
      }
    }
    group.spawn_bg() <| () => {
      ignore(
        @bluez.scan_ble(
          10000,
          on_peer=peer => {
            emit_peer(
              "ble",
              peer.address,
              peer.name,
              @core.ble_endpoint_id(peer.service_data),
              peer.endpoint_info,
              trust,
            )
          },
          log=message => println("[BLE discovery] " + message),
        ),
      ) catch {
        err if @async.is_cancellation_error(err) => raise err
        err => println("[Find] Bluetooth search failed: \{err}")
      }
    }
  }
  println("[Find] Search complete")
}
