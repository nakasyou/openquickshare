///|
test "parse resolved Avahi Quick Share IPv4 peer" {
  let line = "=;wlp194s0;IPv4;I1hUUzX8n14AAA;_FC9F5ED42C8A._tcp;local;Android.local;192.168.11.7;53601;\"n=MpyCMPIIK4wAmYhP5f6SNxc\""
  let peer = @lan.parse_avahi_peer(line).unwrap()
  assert_eq(peer.endpoint, "XTS5")
  assert_eq(peer.address, "192.168.11.7")
  assert_eq(peer.port, 53601)
  assert_eq(peer.endpoint_info.length(), 17)
  assert_true(
    @lan.parse_avahi_peer(
      "=;eth0;IPv4;bad;_FC9F5ED42C8A._tcp;local;x;1.2.3.4;1234;\"n=x\"",
    )
    is None,
  )
}

///|
test "reject a truncated device name in a LAN advertisement" {
  let line = "=;wlan0;IPv4;I1hUUzX8n14AAA;_FC9F5ED42C8A._tcp;local;device.local;192.168.1.5;1234;\"n=IgAAAAAAAAAAAAAAAAAAAAD_eA\""
  assert_true(@lan.parse_avahi_peer(line) is None)
}

///|
test "select a LAN endpoint only when it is unambiguous" {
  let line = "=;wlan0;IPv4;I1hUUzX8n14AAA;_FC9F5ED42C8A._tcp;local;device.local;192.168.1.5;1234;\"n=MpyCMPIIK4wAmYhP5f6SNxc\""
  let peer = @lan.parse_avahi_peer(line).unwrap()
  assert_eq(
    @lan.find_unique_endpoint([peer], "XTS5").unwrap().address,
    "192.168.1.5",
  )
  assert_true(@lan.find_unique_endpoint([peer], "MISS") is Err(_))
  assert_true(@lan.find_unique_endpoint([peer, peer], "XTS5") is Err(_))
}
