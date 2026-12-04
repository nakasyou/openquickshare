///|
test "connection response round trip and validation" {
  let response = @openquickshare.connection_accept()
  assert_eq(
    @openquickshare.connection_response_accepted(response).unwrap(),
    true,
  )
  let request = @openquickshare.connection_request(
    b"PY01", b"OpenQuickShare", b"endpoint", 42, 5,
  )
  let (kind, _) = @openquickshare.parse_offline_frame(request).unwrap()
  assert_eq(kind, 1)
  assert_true(@openquickshare.connection_response_accepted(request) is Err(_))
  assert_true(@openquickshare.parse_offline_frame(b"\x08\x02") is Err(_))
}

///|
test "connection request advertises the selected upgrade media" {
  let request = @openquickshare.connection_request_with_media(
    b"ABCD",
    b"peer",
    b"info",
    42,
    [5, 8, 4],
  )
  assert_true(@openquickshare.connection_request_supports(request, 5))
  assert_true(@openquickshare.connection_request_supports(request, 8))
  assert_true(@openquickshare.connection_request_supports(request, 4))
  assert_false(@openquickshare.connection_request_supports(request, 3))
}

///|
test "connection response reports optional safe-disconnect capability" {
  assert_true(
    @openquickshare.connection_response_safe_disconnect_version(
      @openquickshare.connection_accept(),
    )
    is Ok(None),
  )
  let response = @openquickshare.offline_frame(2, 3, b"\x18\x01\x38\x04")
  assert_true(
    @openquickshare.connection_response_safe_disconnect_version(response)
    is Ok(Some(4UL)),
  )
}
