///|
async fn main {
  let peers = @lan.scan_lan(log=message => println("[LAN discovery] " + message)) catch {
    err if @async.is_cancellation_error(err) => raise err
    err => {
      println("[LAN discovery] Search failed: \{err}")
      raise err
    }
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
          "[LAN discovery] Account certificates unavailable; ownership is unknown",
        )
        None
      }
    }
  } else {
    None
  }
  let now = @env.now() / 1000UL
  for peer in peers {
    let ownership = match trust {
      Some(value) if value.advertised_same_account(peer.endpoint_info, now) =>
        "same-account-candidate"
      _ => "unknown"
    }
    println(
      "[LAN discovery] Endpoint \{peer.endpoint}: ownership=\{ownership} (requires connection verification)",
    )
    println(
      "\{peer.endpoint}\t\{peer.name}\t\{peer.address}:\{peer.port}\t\{peer.interface_name}\t\{ownership}",
    )
  }
  if peers.is_empty() {
    println("No Quick Share devices found.")
  }
}
