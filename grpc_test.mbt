///|
test "gRPC unary message framing validates length and compression" {
  assert_eq(
    @openquickshare.grpc_frame(b"abc").unwrap(),
    b"\x00\x00\x00\x00\x03abc",
  )
  assert_eq(
    @openquickshare.grpc_unframe(b"\x00\x00\x00\x00\x03abc").unwrap(),
    b"abc",
  )
  assert_true(
    @openquickshare.grpc_unframe(b"\x01\x00\x00\x00\x03abc") is Err(_),
  )
  assert_true(
    @openquickshare.grpc_unframe(b"\x00\x00\x00\x00\x04abc") is Err(_),
  )
}
