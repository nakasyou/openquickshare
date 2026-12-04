///|
test "LAN upgrade request includes explicit unsupported client role" {
  let (kind, body) = parse_offline_frame(upgrade_lan_request()).unwrap()
  assert_eq(kind, 4)
  let event = decode_fields(body).unwrap()
  assert_eq(field_number(event, 1), Some(7UL))
  let path = decode_fields(field_bytes(event, 2).unwrap()).unwrap()
  assert_eq(field_number(path, 1), Some(5UL))
  let request = decode_fields(field_bytes(path, 10).unwrap()).unwrap()
  assert_eq(field_bytes(request, 1), Some(b"\x05"))
  let metadata = decode_fields(field_bytes(request, 2).unwrap()).unwrap()
  let role = decode_fields(field_bytes(metadata, 12).unwrap()).unwrap()
  assert_eq(field_number(role, 2), Some(0UL))
}

///|
fn test_direct_offer(
  ssid : Bytes,
  password : Bytes,
  name : Bytes,
  pin : Bytes,
  port : UInt64,
  disable_encryption~ : Bool = false,
) -> Bytes {
  let credentials : Array[Byte] = []
  if ssid.length() > 0 {
    append_bytes_field(credentials, 1, ssid)
  }
  if password.length() > 0 {
    append_bytes_field(credentials, 2, password)
  }
  append_number_field(credentials, 3, port)
  append_number_field(credentials, 4, 2412UL)
  append_bytes_field(credentials, 5, b"192.168.49.1")
  if pin.length() > 0 {
    append_bytes_field(credentials, 8, pin)
  }
  if name.length() > 0 {
    append_bytes_field(credentials, 9, name)
  }
  let path : Array[Byte] = []
  append_number_field(path, 1, 8UL)
  append_bytes_field(path, 6, Bytes::from_array(credentials))
  if disable_encryption {
    append_number_field(path, 7, 1UL)
  }
  append_number_field(path, 9, 1UL)
  let body : Array[Byte] = []
  append_number_field(body, 1, 1UL)
  append_bytes_field(body, 2, Bytes::from_array(path))
  offline_frame(4, 5, Bytes::from_array(body))
}

///|
test "Wi-Fi Direct password and device-name offers decode" {
  let offer = test_direct_offer(b"DIRECT-xy", b"password", b"", b"", 8123UL)
  let path = parse_direct_upgrade_path(offer).unwrap()
  assert_eq(path.ssid, "DIRECT-xy")
  assert_eq(path.password, "password")
  assert_eq(path.gateway, "192.168.49.1")
  assert_eq(path.port, 8123)
  assert_true(path.introduction_ack)
  assert_false(path.disable_encryption())
  let plaintext = parse_direct_upgrade_path(
    test_direct_offer(
      b"DIRECT-xy",
      b"password",
      b"",
      b"",
      8123UL,
      disable_encryption=true,
    ),
  ).unwrap()
  assert_true(plaintext.disable_encryption())
  assert_true(
    parse_upgrade_event(upgrade_introduction(b"CLNT", disable_encryption=true))
    is Ok(Introduction(_, true)),
  )
  assert_true(
    parse_upgrade_event(upgrade_introduction(b"CLNT"))
    is Ok(Introduction(_, false)),
  )
  let named = parse_direct_upgrade_path(
    test_direct_offer(b"", b"", b"Pixel", b"12345670", 8765UL),
  ).unwrap()
  assert_eq(named.device_name, "Pixel")
  assert_eq(named.pin, "12345670")
}

///|
test "Wi-Fi Direct offer rejects invalid credentials" {
  assert_true(
    parse_direct_upgrade_path(
      test_direct_offer(b"DIRECT-xy", b"", b"", b"", 5UL),
    )
    is Err(_),
  )
  assert_true(
    parse_direct_upgrade_path(
      test_direct_offer(b"", b"", b"Pixel", b"123", 5UL),
    )
    is Err(_),
  )
  assert_true(
    parse_direct_upgrade_path(
      test_direct_offer(b"", b"", b"Pixel", b"12345670", 0UL),
    )
    is Err(_),
  )
  assert_true(
    parse_direct_upgrade_path(
      test_direct_offer(b"", b"", b"Pixel\nname", b"12345670", 5UL),
    )
    is Err(_),
  )
}
