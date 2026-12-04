///|
test "decrypt Python multi-segment cloud attachment" {
  let key = b"\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f"
  let ciphertext = b"\x28\x00\x01\x02\x03\x04\x05\x06\x07\x08\x09\x0a\x0b\x0c\x0d\x0e\x0f\x10\x11\x12\x13\x14\x15\x16\x17\x18\x19\x1a\x1b\x1c\x1d\x1e\x1f\x00\x01\x02\x03\x04\x05\x06\xb9\x90\xa4\xee\xb2\xfe\xfb\xee\x00\x6f\x0a\x6a\x52\xa9\xed\xb3\x43\x7f\x8b\x1e\xd2\x0a\x26\xe3\x72\xe0\xb3\xa9\xb1\x47\x16\x38\x30\xab\xb7\x48\x7e\xc3\xcf\x50\xcd\xdb\xd9\xf3\x1a\x47\xfa\x68\x68\xa9\xff\x67\xc9\xc2\xab\x05\x4e\x36\xde\x65\xb5\xcb\x9b\xbf\x40\x50\x53\x72\xd5\x8c\xd8\x8d\x70\x03\x97\x9e\xd6\x9b\xcc\x45\x16\xcb\x50\xd7\x3f\x4a\x37\x70\x8d\xec\xb1\x4f\x89\x25\xd8\x23\x68\x9b\x3c\x18\x0a\x6f\x19\x87\xc3\x77\x6a\xba\xfd\x04\x14\x65\xe3"
  let expected = b"cloud file interoperability 0123456789 abcdefghijklmnopqrstuvwxyz"
  let salt = key
  let prefix = b"\x00\x01\x02\x03\x04\x05\x06"
  assert_eq(
    @openquickshare.cloud_encrypt_attachment(
      expected, key, b"file-id", b"fileEncryption", 64, salt, prefix,
    ),
    Ok(ciphertext),
  )
  assert_eq(
    @openquickshare.cloud_decrypt_attachment(
      ciphertext, key, b"file-id", b"fileEncryption", 64,
    ),
    Ok(expected),
  )
  assert_true(
    @openquickshare.cloud_decrypt_attachment(
      ciphertext, key, b"wrong-id", b"fileEncryption", 64,
    )
    is Err(_),
  )
}

///|
test "streaming cloud encryption matches one-shot for segment boundaries" {
  let key = Bytes::make(32, b'\x01')
  let salt = Bytes::make(32, b'\x02')
  let prefix = Bytes::make(7, b'\x03')
  let data = Bytes::make(43, b'\x41')
  let enc = @openquickshare.CloudEncryptor::new(
    key, b"file", b"fileEncryption", 80, salt, prefix,
  ).unwrap()
  let first = enc.segment(data[:24].to_owned(), false).unwrap()
  let last = enc.segment(data[24:].to_owned(), true).unwrap()
  let expected = @openquickshare.cloud_encrypt_attachment(
    data, key, b"file", b"fileEncryption", 80, salt, prefix,
  ).unwrap()
  assert_eq(first + last, expected)
  assert_true(enc.segment(b"", true) is Err(_))
}

///|
test "streaming cloud decrypt validates every segment" {
  let key = Bytes::make(32, b'\x01')
  let salt = Bytes::make(32, b'\x02')
  let prefix = Bytes::make(7, b'\x03')
  let data = Bytes::make(43, b'\x41')
  let encrypted = @openquickshare.cloud_encrypt_attachment(
    data, key, b"file", b"fileEncryption", 80, salt, prefix,
  ).unwrap()
  let decoder = @openquickshare.CloudDecryptor::new(
    key,
    b"file",
    b"fileEncryption",
    80,
    encrypted[:40].to_owned(),
  ).unwrap()
  let first = decoder.segment(encrypted[40:80].to_owned(), false).unwrap()
  let last = decoder.segment(encrypted[80:].to_owned(), true).unwrap()
  assert_eq(first + last, data)
  assert_true(decoder.segment(b"", true) is Err(_))
  let bad = @openquickshare.CloudDecryptor::new(
    key,
    b"other",
    b"fileEncryption",
    80,
    encrypted[:40].to_owned(),
  ).unwrap()
  assert_true(bad.segment(encrypted[40:80].to_owned(), false) is Err(_))
}

///|
test "cloud links accept only the Quick Share host and valid keys" {
  let identity = @openquickshare.QrIdentity::generate().unwrap()
  assert_eq(
    @openquickshare.cloud_key_from_link(identity.link()).unwrap(),
    identity.payload(),
  )
  assert_true(
    @openquickshare.cloud_key_from_link(
      "https://quickshare.google.evil.test/qrcode#key=abc",
    )
    is Err(_),
  )
  assert_true(
    @openquickshare.cloud_key_from_link(
      "https://quickshare.google/qrcode#key=abc&x=y",
    )
    is Err(_),
  )
}
