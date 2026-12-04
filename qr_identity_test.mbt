///|
test "QR token matches Python encrypted and unencrypted vectors" {
  let qr = b"\x00\x00\x02\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"
  let plain = b"\x30\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x10\x1f\xe0\xf8\x1c\xb8\x95\xde\x96\x79\xa6\x1b\xa5\x69\x17\xf0\x47"
  let encrypted = b"\x30\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x00\x01\x21\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x73\x64\x46\xac\x69\x8a\x68\x27\x9a\x1a\xb8\xa3\x9c\x47\x2b\x9b\x0c\x3c\x8a\x57\x6c"
  assert_true(@openquickshare.qr_advertisement_matches(qr, plain))
  assert_true(@openquickshare.qr_advertisement_matches(qr, encrypted))
  assert_false(@openquickshare.qr_advertisement_matches(b"bad", encrypted))
  assert_false(@openquickshare.qr_advertisement_matches(qr, b"\x30\x00"))
}

///|
test "fast BLE advertisement validates length" {
  let data = b"\x4a\x17\x23ABCD\x03xyz"
  assert_eq(@openquickshare.ble_endpoint_info(data), Some(b"xyz"))
  assert_eq(@openquickshare.ble_endpoint_id(data), Some(b"ABCD"))
  let extended = @openquickshare.ble_advertisement(b"EFGH", b"xyz", b"\x00\x01").unwrap()
  assert_eq(@openquickshare.ble_endpoint_id(extended), Some(b"EFGH"))
  assert_eq(@openquickshare.ble_endpoint_id(b"\x4a\x17\x23ABCD\x04xyz"), None)
  assert_eq(@openquickshare.ble_endpoint_info(b"\x4a\x17\x23ABCD\x04xyz"), None)
}

///|
test "UKEY2 PIN vectors" {
  assert_eq(@openquickshare.confirmation_pin(Bytes::make(32, b'\x00')), Some(0))
  let bytes = Array::make(32, b'\x00')
  bytes[0] = b'\xff'
  assert_eq(@openquickshare.confirmation_pin(Bytes::from_array(bytes)), Some(1))
  assert_eq(@openquickshare.confirmation_pin(b""), None)
}

///|
test "QR receiver MAC matches Python and rejects changes" {
  let qr = b"\x00\x00\x02\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"
  let mac = b"\xc2\x94\x4b\x27\xdc\x43\x9c\xdb\x97\x19\xc5\x88\x5b\x1b\x81\x3c"
  assert_true(@openquickshare.qr_verify_receiver(qr, b"test-token", mac))
  assert_false(@openquickshare.qr_verify_receiver(qr, b"wrong-token", mac))
}

///|
test "QR identity derives compressed P256 key and signs token" {
  let private_key = Bytes::make(31, b'\x00') + b"\x01"
  let identity = @openquickshare.QrIdentity::from_private(private_key).unwrap()
  assert_eq(
    identity.payload(),
    b"\x00\x00\x03\x6b\x17\xd1\xf2\xe1\x2c\x42\x47\xf8\xbc\xe6\xe5\x63\xa4\x40\xf2\x77\x03\x7d\x81\x2d\xeb\x33\xa0\xf4\xa1\x39\x45\xd8\x98\xc2\x96",
  )
  assert_eq(
    identity.link(),
    "https://quickshare.google/qrcode#key=AAADaxfR8uEsQkf4vOblY6RA8ncDfYEt6zOg9KE5RdiYwpY",
  )
  assert_eq(identity.sign_handshake(b"test-token").unwrap().length(), 64)
  assert_true(identity.sign_handshake(b"") is Err(_))
}
