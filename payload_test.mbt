///|
test "received payload acknowledgement uses Nearby PAYLOAD_ACK packet" {
  let ack = @openquickshare.payload_received_ack(42UL)
  assert_eq(@openquickshare.payload_packet_type(ack).unwrap(), 3)
  assert_eq(@openquickshare.parse_payload_control(ack).unwrap(), (42UL, 3))
  assert_eq(ack, b"\x08\x01\x12\x0a\x08\x03\x22\x06\x08\x03\x12\x02\x08\x2a")
}

///|
test "payload frame validates size and round trips" {
  let chunk : @openquickshare.PayloadChunk = {
    id: 42UL,
    kind: 2,
    total_size: 5UL,
    offset: 2UL,
    index: 1UL,
    last: true,
    data: b"cde",
  }
  let frame = @openquickshare.payload_frame(chunk).unwrap()
  let parsed = @openquickshare.parse_payload_frame(frame).unwrap()
  assert_eq(parsed.id, 42UL)
  assert_eq(parsed.total_size, 5UL)
  assert_eq(parsed.offset, 2UL)
  assert_eq(parsed.index, 1UL)
  assert_eq(parsed.last, true)
  assert_eq(parsed.data, b"cde")
  let incomplete : @openquickshare.PayloadChunk = {
    id: 42UL,
    kind: 2,
    total_size: 5UL,
    offset: 0UL,
    index: 0UL,
    last: true,
    data: b"a",
  }
  assert_true(@openquickshare.payload_frame(incomplete) is Err(_))
}

///|
test "payload bytes match Windows descriptor protobuf" {
  let chunk : @openquickshare.PayloadChunk = {
    id: 42UL,
    kind: 2,
    total_size: 5UL,
    offset: 2UL,
    index: 1UL,
    last: true,
    data: b"cde",
  }
  assert_eq(
    @openquickshare.payload_frame(chunk).unwrap(),
    b"\x08\x01\x12\x1b\x08\x03\x22\x17\x08\x01\x12\x06\x08\x2a\x10\x02\x18\x05\x1a\x0b\x08\x01\x10\x02\x1a\x03cde\x20\x01",
  )
}
