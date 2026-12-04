///|
test "multi file introduction matches Windows descriptor protobuf" {
  let files : Array[@openquickshare.ShareFile] = [
    {
      name: b"a.txt",
      size: 3UL,
      payload_id: 42UL,
      mime_type: b"application/octet-stream",
    },
    {
      name: b"b.bin",
      size: 2UL,
      payload_id: 43UL,
      mime_type: b"application/octet-stream",
    },
  ]
  let wire = @openquickshare.sharing_introduction(files).unwrap()
  assert_eq(
    wire, b"\x08\x01\x12\x58\x08\x01\x12\x54\x0a\x27\x0a\x05a.txt\x18\x2a\x20\x03\x2a\x18application/octet-stream\x30\x2a\x0a\x27\x0a\x05b.bin\x18\x2b\x20\x02\x2a\x18application/octet-stream\x30\x2b\x30\x01",
  )
  let decoded = @openquickshare.parse_sharing_introduction(wire).unwrap()
  assert_eq(decoded.length(), 2)
  assert_eq(decoded[0].name, b"a.txt")
  assert_eq(decoded[1].payload_id, 43UL)
  assert_true(
    @openquickshare.sharing_introduction([files[0], files[0]]) is Err(_),
  )
  assert_eq(
    @openquickshare.sharing_response_accepted(
      @openquickshare.sharing_response(true),
    ).unwrap(),
    true,
  )
  assert_eq(
    @openquickshare.sharing_response_accepted(
      @openquickshare.sharing_response(false),
    ).unwrap(),
    false,
  )
}

///|
test "paired-key fields and result" {
  let wire = @openquickshare.sharing_paired_key(
    b"signature",
    b"hash",
    Some(b"qr"),
  )
  let (signature, hash, qr) = @openquickshare.parse_sharing_paired_key(wire).unwrap()
  assert_eq(signature, b"signature")
  assert_eq(hash, b"hash")
  assert_eq(qr, Some(b"qr"))
  assert_eq(
    @openquickshare.parse_sharing_paired_result(
      @openquickshare.sharing_paired_result(3).unwrap(),
    ).unwrap(),
    3,
  )
  assert_true(@openquickshare.sharing_paired_result(0) is Err(_))
}

///|
test "parse text introduction from Windows descriptor protobuf" {
  let wire = b"\x08\x01\x12\x16\x08\x01\x12\x12\x12\x0e\x12\x04Test\x18\x01\x20\x2c\x28\x11\x30\x2c\x30\x01"
  let items = @openquickshare.parse_sharing_items(wire).unwrap()
  assert_eq(items.length(), 1)
  assert_eq(items[0].name, b"received-text.txt")
  assert_eq(items[0].payload_id, 44UL)
  assert_eq(items[0].size, 17UL)
  assert_true(items[0].is_text)
}
