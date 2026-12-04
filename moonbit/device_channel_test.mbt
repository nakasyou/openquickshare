///|
test "device channel exchanges and rejects replay" {
  let a_key = b"0123456789abcdef0123456789abcdef"
  let b_key = b"abcdef0123456789abcdef0123456789"
  let a = @openquickshare.DeviceChannel::new(a_key, b_key).unwrap()
  let b = @openquickshare.DeviceChannel::new(b_key, a_key).unwrap()
  let first = a.encode(b"first", b"0123456789abcdef").unwrap()
  let second = a.encode(b"second", b"fedcba9876543210").unwrap()
  assert_true(b.decode(second) is Err(_))
  assert_eq(b.decode(first).unwrap(), b"first")
  assert_true(b.decode(first) is Err(_))
  assert_eq(b.decode(second).unwrap(), b"second")
  let reply = b.encode(b"reply", b"1111111111111111").unwrap()
  assert_eq(a.decode(reply).unwrap(), b"reply")
}
