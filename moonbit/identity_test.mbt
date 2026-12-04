///|
test "PublishDevice request matches Windows descriptor" {
  let creds : Array[@openquickshare.IdentityCredential] = [
    { id: 42UL, certificate: b"abc", expires: 100UL, },
  ]
  let request = @openquickshare.publish_device_request(
    "0123456789abcdef0123456789abcdef", "OpenQuickShare", creds,
  ).unwrap()
  assert_eq(
    request, b"\x0a\x4f\x0a\x28devices/0123456789abcdef0123456789abcdef\x12\x0eOpenQuickShare\x18\x01\x22\x11\x08\x01\x12\x0d\x08\x2a\x10\x01\x1a\x03abc\x2a\x02\x08\x64",
  )
  assert_true(
    @openquickshare.publish_device_request("bad", "name", creds) is Err(_),
  )
}
