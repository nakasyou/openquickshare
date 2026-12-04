///|
test "Weave reassembles wrapped BLE frame and wraps sequence counter" {
  let tx = @openquickshare.Weave::new(20).unwrap()
  let rx = @openquickshare.Weave::new(20).unwrap()
  let frame = Bytes::make(200, b'\x42')
  let socket_message = @openquickshare.ble_socket_frame(frame).unwrap()
  let packets = tx.fragment(socket_message).unwrap()
  assert_true(packets.length() > 8)
  for i = 0; i < packets.length(); i = i + 1 {
    let result = rx.consume(packets[i]).unwrap()
    if i == packets.length() - 1 {
      assert_eq(
        @openquickshare.parse_ble_socket_frame(result.unwrap()).unwrap(),
        frame,
      )
    } else {
      assert_eq(result, None)
    }
  }
  let next = tx.fragment(b"next").unwrap()
  assert_eq(rx.consume(next[0]).unwrap(), Some(b"next"))
}

///|
test "Weave rejects incorrect counter and closes stream" {
  let rx = @openquickshare.Weave::new(20).unwrap()
  assert_true(rx.consume(b"\x2cwrong") is Err(_))
  assert_true(rx.consume(b"\x1cvalid") is Err(_))
  assert_true(
    @openquickshare.parse_ble_socket_frame(b"\xfc\x9f\x5e\x00\x00\x00\x04bad")
    is Err(_),
  )
  assert_eq(
    @openquickshare.ble_socket_introduction(),
    b"\x00\x00\x00\x08\x01\x12\x07\x0a\x03\xfc\x9f\x5e\x10\x02",
  )
}

///|
test "large negotiated Weave packets round trip and reduce writes" {
  let tx = @openquickshare.Weave::new(512).unwrap()
  let rx = @openquickshare.Weave::new(512).unwrap()
  let data = Bytes::make(4096, b'\x5a')
  let packets = tx.fragment(data).unwrap()
  assert_eq(packets.length(), 9)
  let mut decoded : Bytes? = None
  for packet in packets {
    decoded = rx.consume(packet).unwrap()
  }
  assert_eq(decoded, Some(data))
}
