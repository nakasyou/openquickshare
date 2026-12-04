///|
let resolved_avahi_line = "=;wlan0;IPv4;I1hUUzX8n14AAA;_FC9F5ED42C8A._tcp;local;device.local;192.168.11.7;53601;\"n=MpyCMPIIK4wAmYhP5f6SNxc\""

///|
async test "targeted Avahi lookup returns before the browser exits" {
  let logs : Array[String] = []
  let peers = browse_avahi(
    "sh",
    [
      "-c", "printf '%s\n' '+;unresolved' \"$1\"; exec sleep 30", "avahi-browse",
      resolved_avahi_line,
    ],
    Some("XTS5"),
    1000,
    line => logs.push(line),
  )
  assert_eq(peers.length(), 1)
  assert_eq(peers[0].address, "192.168.11.7")
  assert_false(logs.any(line => line.contains("timed out")))
}

///|
async test "Avahi scan keeps resolved peers when stale services time out" {
  let logs : Array[String] = []
  let peers = browse_avahi(
    "sh",
    [
      "-c", "printf '%s\n' \"$1\" \"$1\"; printf '%s\n' 'Failed to resolve service: Timeout reached' >&2; exec sleep 30",
      "avahi-browse", resolved_avahi_line,
    ],
    None,
    1000,
    line => logs.push(line),
  )
  assert_eq(peers.length(), 1)
  assert_eq(peers[0].endpoint, "XTS5")
  assert_true(logs.any(line => line.contains("timed out")))
  assert_true(logs.any(line => line.contains("Failed to resolve service")))
}

///|
async test "targeted Avahi timeout reports a missing receiver with unrelated peers" {
  let error = Ok(
    browse_avahi(
      "sh",
      [
        "-c", "printf '%s\n' \"$1\"; exec sleep 30", "avahi-browse", resolved_avahi_line,
      ],
      Some("MISS"),
      1000,
      _ => (),
    ),
  ) catch {
    err => Err(err)
  }
  assert_true(error is Err(TransportError("Wi-Fi discovery timed out")))
}
